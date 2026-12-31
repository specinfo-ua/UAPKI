/*
 * Copyright (c) 2026, The UAPKI Project Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package com.specinfosystems.uapki;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.reflect.TypeToken;
import com.google.gson.stream.JsonWriter;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.lang.reflect.Type;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Бібліотека UAPKI.
 * <p>
 * Кожен екземпляр - окрема сесія бібліотеки зі своїм станом (ініціалізація, відкрите сховище ключів, вибраний ключ);
 * сесії можна використовувати паралельно з різних потоків. Режими:
 * <ul>
 * <li>{@link #global()} - глобальний екземпляр бібліотеки (функція process), як у версіях 2.x; {@link #close()} нічого не робить;</li>
 * <li>{@link #Uapki()} - сесія (uapki_session_create);</li>
 * <li>{@link #createSharedMemory()} - спільна пам'ять (кеші сертифікатів і СВС для кількох сесій), дозволені лише методи роботи з кешами;</li>
 * <li>{@link #Uapki(Uapki)} - сесія, яка використовує спільну пам'ять.</li>
 * </ul>
 * Сесію і спільну пам'ять потрібно звільнити викликом {@link #close()} (try-with-resources); якщо цього не зробити,
 * їх звільнить {@link Cleaner} після збирання сміття. Виклик close() з іншого потоку чекає завершення поточних викликів;
 * після close() виклики завершуються {@link UapkiException}.
 * <p>
 * Стан екземпляра ({@link #getUapkiInfo()}, {@link #getOpenedKeyStorage()}, {@link #getSelectedKey()}) не синхронізований:
 * методи, які його змінюють (init, openKeyStorage, selectKey, ...), не слід викликати для одного екземпляра одночасно з різних потоків.
 * <p>
 * Сесії потребують нативної бібліотеки uapki версії 3.0 або новішої.
 */
public final class Uapki implements AutoCloseable {
    private enum Mode { GLOBAL, SESSION, SHARED_MEMORY }

    private static final String DEFAULT_CONFIG = "{}";

    private static final Cleaner CLEANER = Cleaner.create();
    private static final Uapki GLOBAL = new Uapki(Mode.GLOBAL, null);

    private final Mode mode;
    private final Pointer handle;                   //  session or shared memory
    private final Uapki sharedMemory;               //  the shared memory used by the session (keeps it reachable)
    private final Cleaner.Cleanable cleanable;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private boolean closed;                         //  guarded by lock

    private UapkiLibraryInfo uapkiInfo;
    private OpenedKeyStorageInfo openedKeyStorage;
    private SelectedKeyInfo selectedKey;

    /**
     * Створює сесію бібліотеки (uapki_session_create). Сесію потрібно звільнити викликом {@link #close()}
     *
     * @throws UapkiException якщо бібліотека не підтримує сесії або сесію не вдалося створити
     */
    public Uapki() {
        this(Mode.SESSION, null);
    }

    /**
     * Створює сесію, яка використовує спільну пам'ять (кеші сертифікатів і СВС)
     *
     * @param sharedMemory спільна пам'ять ({@link #createSharedMemory()})
     * @throws IllegalArgumentException якщо sharedMemory не є спільною пам'яттю
     */
    public Uapki(Uapki sharedMemory) {
        this(Mode.SESSION, checkSharedMemory(sharedMemory));
    }

    private Uapki(Mode mode, Uapki sharedMemory) {
        this.mode = mode;
        this.sharedMemory = sharedMemory;
        if (mode == Mode.GLOBAL) {
            handle = null;
            cleanable = null;
        } else {
            boolean memory = (mode == Mode.SHARED_MEMORY);
            handle = createHandle(memory);
            cleanable = CLEANER.register(this, new Release(handle, memory));
        }
    }

    private static Uapki checkSharedMemory(Uapki sharedMemory) {
        Objects.requireNonNull(sharedMemory, "sharedMemory");
        if (sharedMemory.mode != Mode.SHARED_MEMORY)
            throw new IllegalArgumentException("an instance of the shared memory is required (Uapki.createSharedMemory)");
        return sharedMemory;
    }

    /**
     * @return глобальний екземпляр бібліотеки (функція process), як у версіях 2.x; його не можна звільнити
     */
    public static Uapki global() {
        return GLOBAL;
    }

    /**
     * Створює спільну пам'ять (uapki_session_shared_memory_create): кеші сертифікатів і СВС для кількох сесій.
     * Дозволені лише методи роботи з кешами; спільну пам'ять потрібно звільнити викликом {@link #close()}
     *
     * @return спільна пам'ять
     * @throws UapkiException якщо бібліотека не підтримує сесії
     */
    public static Uapki createSharedMemory() {
        return new Uapki(Mode.SHARED_MEMORY, null);
    }

    public boolean isGlobal() {
        return mode == Mode.GLOBAL;
    }

    public boolean isSharedMemory() {
        return mode == Mode.SHARED_MEMORY;
    }

    /**
     * @return стан ініціалізованої бібліотеки або null, якщо init не викликано
     */
    public UapkiLibraryInfo getUapkiInfo() {
        return uapkiInfo;
    }

    /**
     * @return відкрите сховище ключів або null
     */
    public OpenedKeyStorageInfo getOpenedKeyStorage() {
        return openedKeyStorage;
    }

    /**
     * @return вибраний ключ або null
     */
    public SelectedKeyInfo getSelectedKey() {
        return selectedKey;
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Native calls
    // ---------------------------------------------------------------------------------------------------------------

    private static UapkiNative lib() {
        return UapkiNative.Holder.get();
    }

    private static Pointer createHandle(boolean memory) {
        UapkiNative lib = lib();        //  an error loading the library itself is not caught
        Pointer h;
        try {
            h = memory ? lib.uapki_session_shared_memory_create() : lib.uapki_session_create();
        } catch (UnsatisfiedLinkError e) {
            throw new UapkiException(0x1016, "NOT_SUPPORTED", null, e);     //  the library before 3.0 has no sessions
        }
        if (h == null)
            throw new UapkiException(0x0001, "MEMORY_ALLOC_ERROR");
        return h;
    }

    //  The release action must not reference the Uapki object
    private static final class Release implements Runnable {
        private final Pointer handle;
        private final boolean memory;

        Release(Pointer handle, boolean memory) {
            this.handle = handle;
            this.memory = memory;
        }

        @Override
        public void run() {
            if (memory)
                lib().uapki_session_shared_memory_free(handle);
            else
                lib().uapki_session_free(handle);
        }
    }

    /**
     * Звільняє сесію або спільну пам'ять; для глобального екземпляра нічого не робить. Якщо з іншого потоку
     * виконується виклик бібліотеки, close() чекає його завершення
     */
    @Override
    public void close() {
        if (mode == Mode.GLOBAL)
            return;

        lock.writeLock().lock();
        try {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        } finally {
            lock.writeLock().unlock();
        }

        uapkiInfo = null;
        openedKeyStorage = null;
        selectedKey = null;
    }

    /**
     * Виконує JSON-запит до бібліотеки (як є) і повертає JSON-відповідь
     *
     * @param request JSON-запит: {"method":"...","parameters":{...}}
     * @return JSON-відповідь
     * @throws UapkiException якщо сесію або спільну пам'ять звільнено
     */
    public String process(String request) {
        byte[] req = toUtf8Z(request == null ? "" : request);
        Pointer p = (mode == Mode.GLOBAL) ? lib().process(req) : processWithHandles(req);
        String result = "{\"errorCode\":-1}";

        if (p != null) {
            try {
                result = p.getString(0, StandardCharsets.UTF_8.name());
            } finally {
                lib().json_free(p);
            }
        }
        return result;
    }

    //  The handles are locked for the time of the call: close() from another thread waits until the call is done
    private Pointer processWithHandles(byte[] req) {
        Lock own = lock.readLock();
        own.lock();
        try {
            if (closed)
                throw (mode == Mode.SHARED_MEMORY) ? memoryClosed() : new UapkiException(0x101D, "INVALID_SESSION");

            if (mode == Mode.SHARED_MEMORY)
                return lib().uapki_session_shared_memory_process(handle, req);

            if (sharedMemory == null)
                return lib().uapki_session_process(handle, null, req);

            Lock memory = sharedMemory.lock.readLock();
            memory.lock();
            try {
                if (sharedMemory.closed)
                    throw memoryClosed();
                return lib().uapki_session_process(handle, sharedMemory.handle, req);
            } finally {
                memory.unlock();
            }
        } finally {
            own.unlock();
            Reference.reachabilityFence(this);
        }
    }

    private static UapkiException memoryClosed() {
        return new UapkiException(0x101E, "INVALID_SHARED_MEMORY");
    }

    private static byte[] toUtf8Z(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        byte[] z = new byte[b.length + 1];
        System.arraycopy(b, 0, z, 0, b.length);
        return z;
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Requests and responses
    // ---------------------------------------------------------------------------------------------------------------

    private static String request(String method) {
        return Json.request(method);
    }

    private static String request(String method, Json.ParamsWriter writeParameters) {
        return Json.request(method, writeParameters);
    }

    private static String requestObject(String method, Object parameters) {
        return Json.requestObject(method, parameters);
    }

    private Json.Response response(String request) {
        return Json.parseResponse(process(request));
    }

    //  The library reports an error - UapkiException; the result has to be present
    private <T> T call(String request, Type resultType) {
        Json.Response response = response(request);
        response.throwOnError();
        T result = response.result(resultType);
        if (result == null)
            throw UapkiException.unexpectedResponse(null);
        return result;
    }

    //  The result is not needed
    private void call(String request) {
        response(request).throwOnError();
    }

    //  The result is the field bytes
    private byte[] callForBytes(String request) {
        byte[] bytes = this.<BytesOnly>call(request, BytesOnly.class).bytes();
        if (bytes == null)
            throw UapkiException.unexpectedResponse(null);
        return bytes;
    }

    private String callForKeyId(String request) {
        String id = this.<KeyIdResult>call(request, KeyIdResult.class).id();
        if (id == null)
            throw UapkiException.unexpectedResponse(null);
        return id;
    }

    private static void writeBase64(JsonWriter w, String name, byte[] bytes) throws IOException {
        w.name(name).value(Json.base64(bytes));
    }

    //  Result containers
    private record CmProviders(List<CmProvider> providers) { }
    private record KeyStoragesList(List<KeyStorage> storages) { }
    private record KeysList(List<Key> keys) { }
    private record KeyIdResult(String id) { }
    private record BytesOnly(byte[] bytes) { }
    private record AddedCerts(List<AddedCert> added) { }
    private record RawVerifyResult(String statusSignature) { }
    private record Asn1Decoded(List<Asn1Item.Raw> decoded) { }
    private record Asn1EncodedItem(String id, byte[] bytes, boolean error) { }
    private record Asn1Encoded(List<Asn1EncodedItem> encoded) { }

    //  Request parameters
    private record OpenKeyStorageParams(String provider, String storage, String password, String mode, String username,
                                        OpenKeyStorageExtParams openParams) { }
    private record OpenKeyStorageRequest(String method, OpenKeyStorageParams parameters) { }
    private record CertRemoveParams(String certId, byte[] bytes, Boolean storage, Boolean permanent) { }
    private record CertsAddParams(List<byte[]> certificates, byte[] bundle, Boolean storage, Boolean permanent) { }
    private record CertsSearchParams(List<String> urls, List<String> keyIds, Boolean permanent) { }
    private record CertBundleParams(List<byte[]> certificates, List<byte[]> crls) { }
    //  checkTrustedRoot: null (not sent) or true
    private record CertVerifyParams(byte[] bytes, String certId, String validationType, String validateTime, Boolean checkTrustedRoot) { }
    private record DigestParams(String hashAlgo, String signAlgo, SignerPublicKey signerPubkey, byte[] bytes, String file, String ptr,
                                Long size) { }
    private record DecryptParams(byte[] bytes, String file, String ptr, Long size, DataOutput output, DecryptOptions options) { }
    private record SignRequest(SignParams.Params signParams, SignParams.Options options, List<JsonObject> dataTbs) { }
    //  ptr/size - data in the memory of this process: the address (hex, big-endian) and the size;
    //  isDigest: null (not sent) or true - content is the hash of the data; digestAlgo - OID of its algorithm (VERIFY)
    private record SignedData(byte[] bytes, byte[] content, String file, String ptr, Long size, Boolean isDigest, String digestAlgo) {
        static SignedData of(byte[] signature, byte[] content, boolean isDigest, HashAlgo digestAlgo) {
            return new SignedData(signature, content, null, null, null, isDigest ? Boolean.TRUE : null, digestAlgo != null ? digestAlgo.oid() : null);
        }

        static SignedData ofFile(byte[] signature, String contentFile) {
            return new SignedData(signature, null, contentFile, null, null, null, null);
        }

        static SignedData ofMemory(byte[] signature, Pointer content, long size) {
            return new SignedData(signature, null, null, Util.hexAddress(content), size, null, null);
        }
    }
    private record VerifyParams(SignedData signature, ValidationOptions options, Boolean returnContent) { }
    private record RawSignParams(String signAlgo, String digestAlgo) { }
    private record RawVerifyParams(SignedData signature, RawSignParams signParams, SignerPublicKey signerPubkey) { }
    //  validationPolicy: the name of a policy (String), its values (ValidationPolicy) or null (the default policy)
    private record EtsiOptions(String validationType, Integer verifySignerInfoIndex, Object validationPolicy, String proofOfExistenceTime) { }
    //  signature - SignedData or XadesDocument
    private record EtsiVerifyParams(Object signature, EtsiOptions options, Boolean returnContent) { }
    private record AugmentParams(SignedData signature, String signatureFormat, Integer signerInfoIndex, AugmentOptions options) { }
    private record Asn1Bytes(byte[] bytes) { }
    private record Asn1Items<T>(List<T> items) { }
    private record TwoPassStep1<T>(T step1) { }
    private record TwoPassStep2<T>(T step2) { }
    private record CsrStep2(byte[] bytes, String signAlgo, byte[] signAlgoParams, byte[] signBytes) { }
    private record XadesStep1Request(String certId, String signAlgo, String digestAlgo, String packaging,
                                     Boolean envelopedSignatureTransform, Boolean includeContentTS,
                                     XadesSignParams.SignaturePolicy signaturePolicy, String signingTime, List<XadesData> references) { }
    private record XadesStep2Request(String signatureFormat, byte[] bytes, String signatureId, byte[] signBytes,
                                     List<XadesData> references, XadesSignParams.Options options) { }
    private record XadesTbs(String id, List<XadesData> references) { }
    private record XadesSignRequest(XadesSignParams.SignParams signParams, XadesSignParams.Options options, List<XadesTbs> dataTbs) { }
    private record XadesSignatures(String digestAlgo, String signerCertId, List<XadesSignature> signatures) { }
    private record XadesDocument(byte[] bytes, List<XadesData> references) { }
    private record XadesVerifyParams(XadesDocument signature, ValidationOptions options, Boolean returnContent) { }
    private record XadesAugmentParams(XadesDocument signature, String signatureFormat, Integer signerInfoIndex, AugmentOptions options) { }

    // ---------------------------------------------------------------------------------------------------------------
    //  INIT, DEINIT, VERSION, PROVIDERS
    // ---------------------------------------------------------------------------------------------------------------

    private void checkInit() {
        if (uapkiInfo == null)
            throw new UapkiException(0x1009, "NOT_INITIALIZED");
    }

    /**
     * Ініціалізує бібліотеку (метод INIT); якщо бібліотеку вже ініціалізовано, нічого не робить і повертає "{}".
     * Каталоги кешів сертифікатів і СВС створюються, якщо їх немає
     *
     * @param parameters параметри INIT
     * @return JSON-відповідь INIT
     */
    public String init(Config parameters) {
        if (uapkiInfo != null)
            return "{}";

        openedKeyStorage = null;
        selectedKey = null;

        try {
            if (parameters.getCertCache() != null && parameters.getCertCache().getPath() != null)
                Files.createDirectories(Path.of(parameters.getCertCache().getPath()));
            if (parameters.getCrlCache() != null && parameters.getCrlCache().getPath() != null)
                Files.createDirectories(Path.of(parameters.getCrlCache().getPath()));
            if (parameters.getTrustListCache() != null && parameters.getTrustListCache().getPath() != null)
                Files.createDirectories(Path.of(parameters.getTrustListCache().getPath()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }

        String res = process(requestObject("INIT", parameters));
        uapkiInfo = createLibraryInfo(res);
        return res;
    }

    /**
     * Ініціалізує бібліотеку з конфігурацією у JSON (параметри методу INIT)
     *
     * @param config JSON-конфігурація; null або "" - конфігурація за замовчуванням "{}"
     * @return JSON-відповідь INIT
     */
    public String init(String config) {
        if (uapkiInfo != null)
            return "{}";

        openedKeyStorage = null;
        selectedKey = null;

        if (config == null || config.isEmpty())
            config = DEFAULT_CONFIG;

        Config parameters;
        try {
            parameters = Json.gson.fromJson(config, Config.class);
        } catch (JsonParseException e) {
            throw new UapkiException(0x1003, "INVALID_JSON_FORMAT", null, e);
        }
        return init(parameters);
    }

    /**
     * Ініціалізує бібліотеку з конфігурацією за замовчуванням
     *
     * @return JSON-відповідь INIT
     */
    public String init() {
        return init((String) null);
    }

    private UapkiLibraryInfo createLibraryInfo(String json) {
        Json.Response response = Json.parseResponse(json);
        response.throwOnError();
        InitResponse init = response.result(InitResponse.class);
        if (init == null)
            throw UapkiException.unexpectedResponse(null);

        VersionInfo version = getVersionInfo();
        TrustListCacheInfo trustLists = init.trustListCache();
        //  The shared memory does not load providers (PROVIDERS is not allowed there)
        List<CmProvider> providers = isSharedMemory() ? new ArrayList<>() : getProviders();
        return new UapkiLibraryInfo(version.version(), init.certCache().countCerts(), init.certCache().countTrustedCerts(),
                init.crlCache().countCrls(), trustLists == null ? 0 : trustLists.countLists(),
                trustLists == null ? 0 : trustLists.countRefusedLists(), providers, version, init);
    }

    /**
     * Деініціалізує бібліотеку (метод DEINIT); відкрите сховище ключів закривається
     */
    public void deinit() {
        checkInit();

        if (openedKeyStorage != null)
            closeKeyStorage();

        call(request("DEINIT"));
        uapkiInfo = null;
    }

    /**
     * @return версія бібліотеки та її складових (метод VERSION)
     */
    public VersionInfo getVersionInfo() {
        return call(request("VERSION"), VersionInfo.class);
    }

    /**
     * @return версія бібліотеки (метод VERSION)
     */
    public String getVersion() {
        return getVersionInfo().version();
    }

    private List<CmProvider> getProviders() {
        return Util.list(this.<CmProviders>call(request("PROVIDERS"), CmProviders.class).providers());
    }

    /**
     * Самотестування криптографічних алгоритмів (метод SELF_TEST)
     *
     * @see #selfTest(boolean)
     */
    public SelfTestResult selfTest() {
        return selfTest(true);
    }

    /**
     * Самотестування криптографічних алгоритмів (метод SELF_TEST). Невдале самотестування - не виняток, а результат, у
     * якому passed = false
     *
     * @param run false - лише стан: що вже перевірено
     */
    public SelfTestResult selfTest(boolean run) {
        Json.Response response = response(request("SELF_TEST", p -> p.name("run").value(run)));
        SelfTestResult result = response.result(SelfTestResult.class);
        if (result != null && !result.algorithms().isEmpty())
            return result;

        response.throwOnError();
        throw UapkiException.unexpectedResponse(null);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Key storages
    // ---------------------------------------------------------------------------------------------------------------

    private void checkStorage() {
        checkStorage(KeyStorageOpenMode.RO);
    }

    private void checkStorage(KeyStorageOpenMode requiredMode) {
        checkInit();

        if (openedKeyStorage == null)
            throw new UapkiException(0x1019, "STORAGE_NOT_OPEN");

        if (requiredMode == KeyStorageOpenMode.RW && openedKeyStorage.mode() == KeyStorageOpenMode.RO)
            throw new UapkiException(0x0412, "READONLY_SESSION");
    }

    /**
     * @return сховища ключів усіх провайдерів, які підтримують перелік сховищ
     */
    public List<KeyStorage> getKeyStorages() {
        return getKeyStorages(null);
    }

    /**
     * @param providers провайдери; null - усі провайдери ініціалізованої бібліотеки
     * @return сховища ключів провайдерів, які підтримують перелік сховищ
     */
    public List<KeyStorage> getKeyStorages(List<CmProvider> providers) {
        checkInit();

        List<KeyStorage> keyStorages = new ArrayList<>();
        if (providers == null)
            providers = uapkiInfo.providers();

        for (CmProvider provider : providers) {
            if (!provider.supportListStorages())
                continue;

            List<KeyStorage> storages;
            try {
                storages = this.<KeyStoragesList>call(request("STORAGES", p -> p.name("provider").value(provider.id())),
                        KeyStoragesList.class).storages();
            } catch (UapkiException e) {
                //  A provider that cannot list its storages now (no PKCS#11 module is loaded, a token fails) gives none:
                //  the storages of the other providers are still listed
                continue;
            }

            for (KeyStorage storage : Util.list(storages)) {
                storage.setProviderId(provider.id());
                keyStorages.add(storage);
            }
        }

        return keyStorages;
    }

    /**
     * Що сховище ключів повідомляє про себе, без його відкриття (метод STORAGE_INFO). Провайдер PKCS12 цього не підтримує
     */
    public KeyStorage getKeyStorageInfo(String providerId, String storageId) {
        checkInit();

        KeyStorage storage = call(request("STORAGE_INFO", p -> {
            p.name("provider").value(providerId);
            p.name("storage").value(storageId);
        }), KeyStorage.class);
        storage.setProviderId(providerId);
        return storage;
    }

    //  .P12 and .PFX in any case of letters are written to as .p12 and .pfx are
    private static boolean isPkcs12(String fileName) {
        String ext = Util.extension(fileName);
        return ext.equalsIgnoreCase(".p12") || ext.equalsIgnoreCase(".pfx");
    }

    /**
     * Відкриває сховище ключів (метод OPEN), завантажує перелік ключів з сертифікатами
     *
     * @param storage сховище ({@link #getKeyStorages()} або {@link KeyStorage#KeyStorage(String, String)})
     * @param passwd  пароль
     * @param mode    режим відкриття
     */
    public void openKeyStorage(KeyStorage storage, String passwd, KeyStorageOpenMode mode) {
        openKeyStorage(storage, passwd, mode, null, null);
    }

    /**
     * Відкриває сховище ключів (метод OPEN), завантажує перелік ключів з сертифікатами
     *
     * @param storage     сховище
     * @param passwd      пароль
     * @param mode        режим відкриття
     * @param loginParams параметри входу (передаються JSON-рядком у параметрі username) або null
     * @param openParams  додаткові параметри відкриття або null
     */
    public void openKeyStorage(KeyStorage storage, String passwd, KeyStorageOpenMode mode,
                               OpenKeyStorageLoginParams loginParams, OpenKeyStorageExtParams openParams) {
        if (openedKeyStorage != null)
            closeKeyStorage();

        //  A file of another format (JKS, PKCS #8) is only read
        if (mode == KeyStorageOpenMode.RW && "PKCS12".equals(storage.providerId()) && !isPkcs12(storage.id()))
            mode = KeyStorageOpenMode.RO;

        OpenKeyStorageParams parameters = new OpenKeyStorageParams(storage.providerId(), storage.id(), passwd, mode.name(),
                loginParams != null ? Json.gson.toJson(loginParams) : null, openParams);
        KeyStorageInfo info = call(requestObject("OPEN", parameters), KeyStorageInfo.class);

        openedKeyStorage = new OpenedKeyStorageInfo(storage, info,
                (mode == KeyStorageOpenMode.RO) ? KeyStorageOpenMode.RO : KeyStorageOpenMode.RW);
        updateKeysInOpenedStorage(true);
    }

    /**
     * Відкриває файлове сховище ключів PKCS#12 (метод OPEN), завантажує перелік ключів з сертифікатами.
     * Файли з розширенням, відмінним від .p12 і .pfx (наприклад, Key-6.dat, .jks), відкриваються лише для читання
     *
     * @param fileName ім'я файлу
     * @param passwd   пароль
     * @param mode     режим відкриття
     */
    public void openKeyStorage(String fileName, String passwd, KeyStorageOpenMode mode) {
        openKeyStorage(new KeyStorage(fileName, "PKCS12"), passwd, mode);
    }

    /**
     * Відкриває файл ключів (PKCS #12, JKS, PKCS #8), заданий його вмістом (метод OPEN); сховище лише читається
     *
     * @param storageBytes вміст файлу
     * @param passwd       пароль
     */
    public void openKeyStorageInMemory(byte[] storageBytes, String passwd) {
        OpenKeyStorageExtParams openParams = new OpenKeyStorageExtParams();
        openParams.bytes = storageBytes;
        openKeyStorage(new KeyStorage("file://memory", "PKCS12"), passwd, KeyStorageOpenMode.RO, null, openParams);
    }

    /**
     * Відкриває сховище ключів JSON-запитом OPEN (як є); у разі успіху оновлює стан відкритого сховища
     *
     * @param openCmd JSON-запит OPEN
     * @return JSON-відповідь
     */
    public String openKeyStorageCmd(String openCmd) {
        if (openedKeyStorage != null)
            closeKeyStorage();

        OpenKeyStorageRequest req;
        try {
            req = Json.gson.fromJson(openCmd, OpenKeyStorageRequest.class);
        } catch (JsonParseException e) {
            throw new UapkiException(0x1003, "INVALID_JSON_FORMAT", null, e);
        }
        String res = process(openCmd);
        Json.Response response = Json.parseResponse(res);
        if (response.errorCode == 0) {
            KeyStorageInfo info = response.result(KeyStorageInfo.class);
            OpenKeyStorageParams p = req.parameters();
            if (info == null || p == null || p.storage() == null || p.provider() == null)
                throw UapkiException.unexpectedResponse(null);

            //  Without the mode the library opens a storage for reading and writing
            openedKeyStorage = new OpenedKeyStorageInfo(new KeyStorage(p.storage(), p.provider()), info,
                    "RO".equals(p.mode()) ? KeyStorageOpenMode.RO : KeyStorageOpenMode.RW);
            updateKeysInOpenedStorage(true);
        }

        return res;
    }

    /**
     * Закриває відкрите сховище ключів (метод CLOSE)
     */
    public void closeKeyStorage() {
        checkStorage();

        //  The library forgets the storage even when its provider fails to close it (a token pulled out):
        //  the state here is cleared in any case, or no storage could be opened until the restart
        try {
            call(request("CLOSE"));
        } finally {
            openedKeyStorage = null;
            selectedKey = null;
        }
    }

    /**
     * Змінює пароль відкритого (для запису) сховища ключів (метод CHANGE_PASSWORD)
     */
    public void changePassword(String newPassword) {
        checkStorage(KeyStorageOpenMode.RW);
        call(request("CHANGE_PASSWORD", p -> p.name("newPassword").value(newPassword)));
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Keys
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Оновлює перелік ключів відкритого сховища (метод KEYS) без сертифікатів
     */
    public void updateKeysInOpenedStorage() {
        updateKeysInOpenedStorage(false);
    }

    /**
     * Оновлює перелік ключів відкритого сховища (метод KEYS)
     *
     * @param withCerts завантажити також сертифікати ключів з кешу сертифікатів
     */
    public void updateKeysInOpenedStorage(boolean withCerts) {
        updateKeysInOpenedStorage(withCerts, false);
    }

    /**
     * Оновлює перелік ключів відкритого сховища (метод KEYS)
     *
     * @param withCerts       завантажити також сертифікати ключів з кешу сертифікатів
     * @param returnPublicKey отримати також відкриті ключі ({@link Key#publicKey()})
     */
    public void updateKeysInOpenedStorage(boolean withCerts, boolean returnPublicKey) {
        checkInit();
        checkStorage();

        KeysList ret = call(request("KEYS", p -> {
            if (returnPublicKey)
                p.name("returnPublicKey").value(true);
        }), KeysList.class);

        List<Key> keys = new ArrayList<>(Util.list(ret.keys()));
        if (withCerts) {
            for (Key key : keys) {
                List<String> ids = new ArrayList<>();
                ids.add(key.id());
                if (key.keyId2() != null)
                    ids.add(key.keyId2());
                //  The keys of the storage are listed even when the certificates of a key are not given
                try {
                    key.setCerts(getCertsShortInfoList(false, 0, null, ids));
                } catch (UapkiException e) {
                    key.setCerts(new ArrayList<>());
                }
            }
        }

        openedKeyStorage.storage().setKeys(keys);
    }

    private void setSelectedKey(Key key) {
        selectedKey = new SelectedKeyInfo(key, key.certId() != null ? getCertInfo(key.certId()) : null);
    }

    private void selectKeyRequest(String name, String value) {
        checkInit();
        checkStorage();

        //  The library has no key or another key selected when the request or reading its certificate fails:
        //  the key selected before is not kept here
        selectedKey = null;
        setSelectedKey(call(request("SELECT_KEY", p -> p.name(name).value(value)), Key.class));
    }

    /**
     * Вибирає ключ за ідентифікатором сертифіката (метод SELECT_KEY)
     */
    public void selectKeyByCert(String certId) {
        selectKeyRequest("certId", certId);
    }

    /**
     * Вибирає ключ за ідентифікатором (метод SELECT_KEY)
     */
    public void selectKey(String keyId) {
        selectKeyRequest("id", keyId);
    }

    /**
     * Вибирає ключ (метод SELECT_KEY)
     */
    public void selectKey(Key key) {
        selectKey(key.id());
    }

    /**
     * Вибирає ключ JSON-запитом SELECT_KEY (як є); у разі успіху оновлює стан вибраного ключа
     *
     * @param selectCmd JSON-запит SELECT_KEY
     * @return JSON-відповідь
     */
    public String selectKeyCmd(String selectCmd) {
        checkInit();
        checkStorage();

        String res = process(selectCmd);
        Json.Response response = Json.parseResponse(res);
        if (response.errorCode == 0) {
            Key key = response.result(Key.class);
            if (key == null)
                throw UapkiException.unexpectedResponse(null);
            setSelectedKey(key);
        }
        return res;
    }

    /**
     * Видаляє ключ зі сховища, відкритого для запису (метод DELETE_KEY)
     */
    public void deleteKey(Key key) {
        checkInit();
        checkStorage(KeyStorageOpenMode.RW);

        call(request("DELETE_KEY", p -> p.name("id").value(key.id())));

        if (selectedKey != null && selectedKey.key() != null && selectedKey.key().id().equals(key.id()))
            selectedKey = null;
    }

    /**
     * Генерує ключ у сховищі, відкритому для запису (метод CREATE_KEY)
     *
     * @param label       мітка ключа
     * @param application застосування
     * @param mechanism   OID механізму (алгоритму ключа)
     * @param parameter   OID параметра ключа
     * @param isKep       ключ узгодження ключів
     * @return ідентифікатор ключа
     */
    public String generateKey(String label, String application, String mechanism, String parameter, boolean isKep) {
        return generateKey(label, application, mechanism, parameter, isKep, null);
    }

    /**
     * Генерує ключ у сховищі, відкритому для запису (метод CREATE_KEY)
     *
     * @param pivSlot "9A", "9C", "9D", "9E" - згенерувати ключ у цій комірці PIV ({@link KeyStorageInfo#piv()}), яка має
     *                бути порожньою; label і isKep тоді не використовуються, а сертифікат ключа потрапляє в комірку сам.
     *                null - звичайний ключ
     * @see #generateKey(String, String, String, String, boolean)
     */
    public String generateKey(String label, String application, String mechanism, String parameter, boolean isKep, String pivSlot) {
        checkStorage(KeyStorageOpenMode.RW);

        return callForKeyId(request("CREATE_KEY", p -> {
            p.name("mechanismId").value(mechanism);
            p.name("parameterId").value(parameter);
            p.name("label").value(label);
            p.name("application").value(application);
            if (pivSlot != null)
                p.name("pivSlot").value(pivSlot);
            writeKeyFlags(p, isKep);
        }));
    }

    private static void writeKeyFlags(JsonWriter p, boolean isKep) throws IOException {
        p.name("flags").beginObject();
        p.name("keyAgreement").value(isKep);
        p.endObject();
    }

    /**
     * Стан вибраного ключа (метод KEY_STATE). Для ключа з {@link Key#needsButton()} запитується перед підписанням і поки
     * очікується користувач: ready - кнопку натиснуто (BUTTON_EACH - і це натискання ще не використано)
     */
    public KeyState getKeyState() {
        checkInit();
        checkStorage();

        return call(request("KEY_STATE"), KeyState.class);
    }

    /**
     * Вибраний ключ як PKCS #8 PrivateKeyInfo без зашифрування (метод EXPORT_KEY). Ключі віддає лише файлове сховище;
     * токен - помилка NOT_SUPPORTED. Масив тримають у пам'яті до {@link #importKey} і після цього затирають
     */
    public byte[] exportKey() {
        checkInit();
        checkStorage();

        return callForBytes(request("EXPORT_KEY"));
    }

    /**
     * Вибраний ключ, зашифрований паролем (метод EXPORT_KEY)
     *
     * @param password   пароль
     * @param cipher     алгоритм шифрування (OID) або null - за замовчуванням бібліотеки
     * @param kdf        функція формування ключа (OID) або null - за замовчуванням бібліотеки
     * @param iterations кількість ітерацій або null - за замовчуванням бібліотеки
     */
    public ExportedKey exportKey(String password, String cipher, String kdf, Integer iterations) {
        checkInit();
        checkStorage();

        return call(request("EXPORT_KEY", p -> {
            p.name("password").value(password);
            if (cipher != null)
                p.name("cipher").value(cipher);
            if (kdf != null)
                p.name("kdf").value(kdf);
            if (iterations != null)
                p.name("iterations").value(iterations);
        }), ExportedKey.class);
    }

    /**
     * Записує у відкрите сховище ключ з PKCS #8 PrivateKeyInfo без зашифрування - результату {@link #exportKey()} (метод
     * IMPORT_KEY). Ключ стає вибраним. Сесія має одне відкрите сховище, тож ключ переносять у три кроки: exportKey з
     * першого сховища, закрити його і відкрити друге, importKey
     *
     * @param privateKeyInfo ключ
     * @param label          мітка ключа
     * @param isKep          ключ узгодження ключів
     * @return ідентифікатор ключа
     */
    public String importKey(byte[] privateKeyInfo, String label, boolean isKep) {
        return importKey(privateKeyInfo, label, isKep, null);
    }

    /**
     * Записує у відкрите сховище ключ (метод IMPORT_KEY)
     *
     * @param privateKeyInfo ключ PKCS #8: PrivateKeyInfo або, якщо задано password, EncryptedPrivateKeyInfo
     * @param password       пароль зашифрованого ключа або null
     * @see #importKey(byte[], String, boolean)
     */
    public String importKey(byte[] privateKeyInfo, String label, boolean isKep, String password) {
        checkStorage(KeyStorageOpenMode.RW);

        return callForKeyId(request("IMPORT_KEY", p -> {
            writeBase64(p, "bytes", privateKeyInfo);
            if (password != null)
                p.name("password").value(password);
            p.name("label").value(label);
            writeKeyFlags(p, isKep);
        }));
    }

    /**
     * Готує вибраний ключ до використання (метод INIT_KEY_USAGE); більшості сховищ це не потрібно
     *
     * @param parameters параметри, яких потребує сховище: JSON-об'єкт або null
     */
    public void initKeyUsage(String parameters) {
        checkInit();
        checkStorage();

        JsonObject json;
        try {
            json = parameters == null ? new JsonObject() : JsonParser.parseString(parameters).getAsJsonObject();
        } catch (JsonParseException | IllegalStateException e) {
            throw new UapkiException(0x1003, "INVALID_JSON_FORMAT", null, e);
        }
        call(requestObject("INIT_KEY_USAGE", json));
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Certificates
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * @param cert сертифікат
     * @return відомості про сертифікат (метод CERT_INFO); якщо сертифікат є в кеші - з тим, що бібліотека знає про
     *         довіру до нього (trusted, trustListSigner, trustServices)
     */
    public Certificate getCertInfo(byte[] cert) {
        checkInit();

        return call(request("CERT_INFO", p -> writeBase64(p, "bytes", cert)), Certificate.class);
    }

    /**
     * Додає довірчий список (ETSI TS 119 612, XML) (метод ADD_TRUST_LIST). Список приймається, якщо підписаний одним
     * із сертифікатів trustListCache.trustListSignerCerts методу INIT і його порядковий номер не менший за вже прийнятий
     *
     * @param trustList XML-документ довірчого списку
     * @return відомості про прийнятий список
     */
    public TrustListInfo addTrustList(byte[] trustList) {
        checkInit();

        return call(request("ADD_TRUST_LIST", p -> writeBase64(p, "bytes", trustList)), TrustListInfo.class);
    }

    /**
     * Прийняті довірчі списки: остання прийнята версія кожного списку (метод LIST_TRUST_LISTS)
     */
    public List<AcceptedTrustList> listTrustLists() {
        checkInit();

        return this.<AcceptedTrustLists>call(request("LIST_TRUST_LISTS"), AcceptedTrustLists.class).trustLists();
    }

    /**
     * Адреси довірчих списків (trustListCache.trustListUrls методу INIT) і останній запит до кожної з них
     * (метод LIST_TRUST_LISTS); без адрес - порожній список
     */
    public List<TrustListUpdateInfo> listTrustListUpdates() {
        checkInit();

        return this.<AcceptedTrustLists>call(request("LIST_TRUST_LISTS"), AcceptedTrustLists.class).updates();
    }

    /**
     * Вилучає прийнятий довірчий список (метод REMOVE_TRUST_LIST): сертифікати більше не є довіреними за ним, файл списку
     * в каталозі довірчих списків видаляється. Для списку, адресу якого в налаштуваннях змінено або прибрано
     *
     * @param listId ідентифікатор списку (AcceptedTrustList.listId)
     */
    public void removeTrustList(String listId) {
        checkInit();

        call(request("REMOVE_TRUST_LIST", p -> p.name("listId").value(listId)));
    }

    /**
     * Додає довірчий список, заданий текстом XML-документа (метод ADD_TRUST_LIST)
     */
    public TrustListInfo addTrustListText(String trustList) {
        checkInit();

        return call(request("ADD_TRUST_LIST", p -> p.name("text").value(trustList)), TrustListInfo.class);
    }

    /**
     * @param certId ідентифікатор сертифіката
     * @return сертифікат з кешу (метод CERT_INFO)
     */
    public Certificate getCertInfo(String certId) {
        checkInit();

        Certificate cert = call(request("CERT_INFO", p -> p.name("certId").value(certId)), Certificate.class);
        cert.setId(certId);
        return cert;
    }

    /**
     * Перелік сертифікатів (метод LIST_CERTS)
     */
    public CertsList listCerts(ListCertsParams parameters) {
        checkInit();

        return call(requestObject("LIST_CERTS", parameters), CertsList.class);
    }

    /**
     * @return коротка інформація про сертифікати кешу (метод LIST_CERTS)
     */
    public List<CertificateShortInfo> getCertsShortInfoList() {
        return getCertsShortInfoList(false, 0, null, null);
    }

    /**
     * @param storage сертифікати відкритого сховища ключів (інакше - кешу сертифікатів)
     * @return коротка інформація про сертифікати (метод LIST_CERTS)
     */
    public List<CertificateShortInfo> getCertsShortInfoList(boolean storage) {
        return getCertsShortInfoList(storage, 0, null, null);
    }

    /**
     * Коротка інформація про сертифікати (метод LIST_CERTS). Помилка бібліотеки - виняток, а не порожній список:
     * "сертифікатів немає" відрізняється від "перелік не отримано"
     *
     * @param storage  сертифікати відкритого сховища ключів (інакше - кешу сертифікатів)
     * @param offset   зсув
     * @param pageSize розмір сторінки або null
     * @param keyIds   ідентифікатори ключів (subjectKeyIdentifier) для відбору або null
     */
    public List<CertificateShortInfo> getCertsShortInfoList(boolean storage, int offset, Integer pageSize, List<String> keyIds) {
        return Util.list(listCerts(new ListCertsParams()
                .setStorage(storage)
                .setShowCertInfos(true)
                .setOffset(offset)
                .setPageSize(pageSize)
                .setSubjectKeyIdentifiers(keyIds)).certInfos());
    }

    /**
     * @return ідентифікатори сертифікатів кешу (метод LIST_CERTS)
     */
    public List<String> getCerts() {
        return getCerts(false, null);
    }

    /**
     * @param storage сертифікати відкритого сховища ключів (інакше - кешу сертифікатів)
     * @return ідентифікатори сертифікатів (метод LIST_CERTS)
     */
    public List<String> getCerts(boolean storage) {
        return getCerts(storage, null);
    }

    /**
     * @param storage сертифікати відкритого сховища ключів (інакше - кешу сертифікатів)
     * @param keyIds  ідентифікатори ключів (subjectKeyIdentifier) для відбору або null
     * @return ідентифікатори сертифікатів (метод LIST_CERTS)
     */
    public List<String> getCerts(boolean storage, List<String> keyIds) {
        return listCerts(new ListCertsParams().setStorage(storage).setSubjectKeyIdentifiers(keyIds)).certIds();
    }

    /**
     * Видаляє сертифікат з кешу (назавжди) (метод REMOVE_CERT)
     */
    public void removeCert(String certId) {
        removeCert(certId, false, true);
    }

    /**
     * Видаляє сертифікат (метод REMOVE_CERT)
     *
     * @param certId    ідентифікатор сертифіката
     * @param storage   видалити з відкритого для запису сховища ключів (інакше - з кешу)
     * @param permanent видалити також файл з кешу
     */
    public void removeCert(String certId, boolean storage, boolean permanent) {
        removeCert(new CertRemoveParams(certId, null, storage, permanent));
    }

    /**
     * Видаляє сертифікат, заданий його вмістом (метод REMOVE_CERT)
     *
     * @see #removeCert(String, boolean, boolean)
     */
    public void removeCert(byte[] cert, boolean storage, boolean permanent) {
        removeCert(new CertRemoveParams(null, cert, storage, permanent));
    }

    /**
     * Видаляє сертифікати, які потрапили до кешу з перевірених підписів (метод REMOVE_CERT)
     */
    public void removeTemporaryCerts() {
        removeCert(new CertRemoveParams(null, null, null, null));
    }

    private void removeCert(CertRemoveParams parameters) {
        checkInit();

        if (Boolean.TRUE.equals(parameters.storage()))
            checkStorage(KeyStorageOpenMode.RW);

        call(requestObject("REMOVE_CERT", parameters));
    }

    /**
     * Видаляє сертифікат з кешу (назавжди) (метод REMOVE_CERT)
     */
    public void removeCert(Certificate cert) {
        removeCert(cert.id(), false, true);
    }

    /**
     * Видаляє сертифікат (метод REMOVE_CERT)
     */
    public void removeCert(Certificate cert, boolean storage, boolean permanent) {
        removeCert(cert.id(), storage, permanent);
    }

    /**
     * @param certId ідентифікатор сертифіката
     * @return сертифікат з кешу (метод GET_CERT)
     */
    public byte[] getCert(String certId) {
        checkInit();

        return callForBytes(request("GET_CERT", p -> p.name("certId").value(certId)));
    }

    /**
     * Додає сертифікати до кешу (назавжди) (метод ADD_CERT)
     */
    public List<AddedCert> importCerts(List<byte[]> certs) {
        return importCerts(certs, false, true);
    }

    /**
     * Додає сертифікати (метод ADD_CERT). Сертифікат, який не додано, має errorCode у результаті, а решта додається
     *
     * @param certs     сертифікати
     * @param storage   додати до відкритого для запису сховища ключів (інакше - до кешу)
     * @param permanent зберегти у файлах кешу
     * @return результат для кожного сертифіката, у тому самому порядку
     */
    public List<AddedCert> importCerts(List<byte[]> certs, boolean storage, boolean permanent) {
        return addCerts(new CertsAddParams(certs, null, storage, permanent));
    }

    private List<AddedCert> addCerts(CertsAddParams parameters) {
        if (Boolean.TRUE.equals(parameters.storage()))
            checkStorage(KeyStorageOpenMode.RW);
        else
            checkInit();

        return Util.list(this.<AddedCerts>call(requestObject("ADD_CERT", parameters), AddedCerts.class).added());
    }

    /**
     * Додає сертифікат до кешу (назавжди) (метод ADD_CERT)
     *
     * @return доданий сертифікат
     * @throws UapkiException якщо сертифікат не додано
     */
    public AddedCert importCert(byte[] cert) {
        return importCert(cert, false, true);
    }

    /**
     * Додає сертифікат (метод ADD_CERT)
     *
     * @return доданий сертифікат
     * @throws UapkiException якщо сертифікат не додано
     */
    public AddedCert importCert(byte[] cert, boolean storage, boolean permanent) {
        List<AddedCert> addedCerts = importCerts(List.of(cert), storage, permanent);
        if (addedCerts.isEmpty())
            throw UapkiException.unexpectedResponse(null);
        AddedCert added = addedCerts.get(0);
        if (added.errorCode() != 0)
            throw new UapkiException(added.errorCode(), null);
        return added;
    }

    /**
     * Додає сертифікати з PKCS#7-пакета до кешу (назавжди) (метод ADD_CERT)
     *
     * @return кількість нових сертифікатів
     */
    public int importCertBundle(byte[] bundle) {
        return importCertBundle(bundle, false, true);
    }

    /**
     * Додає сертифікати з PKCS#7-пакета (метод ADD_CERT)
     *
     * @return кількість нових сертифікатів
     */
    public int importCertBundle(byte[] bundle, boolean storage, boolean permanent) {
        return (int) importCertsOfBundle(bundle, storage, permanent).stream().filter(AddedCert::isUnique).count();
    }

    /**
     * Додає сертифікати з PKCS#7-пакета (метод ADD_CERT)
     *
     * @return результат для кожного сертифіката пакета, у тому самому порядку
     */
    public List<AddedCert> importCertsOfBundle(byte[] bundle, boolean storage, boolean permanent) {
        return addCerts(new CertsAddParams(null, bundle, storage, permanent));
    }

    /**
     * Шукає сертифікати ключа на CMP-серверах ЦСК і додає їх до кешу (метод SEARCH_CERTS). Запит надсилається на всі
     * сервери одночасно; якщо не відповів жоден, UapkiException (CONNECTION_ERROR)
     *
     * @param urls      адреси CMP-серверів
     * @param keyIds    ідентифікатори одного ключа, від 1 до 4: {@link Key#id()} і {@link Key#keyId2()}
     * @param permanent зберегти у файлах кешу
     */
    public FoundCerts searchCerts(List<String> urls, List<String> keyIds, boolean permanent) {
        checkInit();

        return call(requestObject("SEARCH_CERTS", new CertsSearchParams(urls, keyIds, permanent)), FoundCerts.class);
    }

    /**
     * Створює PKCS#7-пакет сертифікатів і СВС (метод GENERATE_CERTBUNDLE)
     *
     * @param certificates сертифікати або null
     * @param crls         СВС або null
     */
    public byte[] generateCertBundle(List<byte[]> certificates, List<byte[]> crls) {
        checkInit();

        return callForBytes(requestObject("GENERATE_CERTBUNDLE", new CertBundleParams(certificates, crls)));
    }

    private static String validationType(boolean useOcsp, boolean useCrl, Instant validateTime) {
        if (validateTime != null || useCrl)
            return "CRL";
        if (useOcsp)
            return "OCSP";
        return null;
    }

    /**
     * Перевіряє сертифікат без перевірки статусу (метод VERIFY_CERT)
     */
    public CertValidation verifyCert(byte[] cert) {
        return verifyCert(cert, false, false, null);
    }

    /**
     * Перевіряє сертифікат (метод VERIFY_CERT)
     *
     * @param cert         сертифікат
     * @param useOcsp      перевірити статус за OCSP
     * @param useCrl       перевірити статус за СВС
     * @param validateTime час перевірки (перевірка за СВС) або null
     */
    public CertValidation verifyCert(byte[] cert, boolean useOcsp, boolean useCrl, Instant validateTime) {
        return verifyCert(cert, useOcsp, useCrl, validateTime, false);
    }

    /**
     * Перевіряє сертифікат (метод VERIFY_CERT)
     *
     * @param cert             сертифікат
     * @param useOcsp          перевірити статус за OCSP
     * @param useCrl           перевірити статус за СВС
     * @param validateTime     час перевірки (перевірка за СВС) або null
     * @param checkTrustedRoot ланцюжок сертифіката має закінчуватися довіреним кореневим сертифікатом
     *                         (інакше помилка CERT_NOT_TRUSTED)
     * @throws UapkiException якщо бракує сертифіката або СВС, вони є в {@link UapkiException#getDetails()}
     */
    public CertValidation verifyCert(byte[] cert, boolean useOcsp, boolean useCrl, Instant validateTime, boolean checkTrustedRoot) {
        CertVerifyParams parameters = new CertVerifyParams(cert, null, validationType(useOcsp, useCrl, validateTime), Util.timeString(validateTime),
                checkTrustedRoot ? Boolean.TRUE : null);
        return call(requestObject("VERIFY_CERT", parameters), CertValidation.class);
    }

    /**
     * Перевіряє сертифікат з кешу без перевірки статусу (метод VERIFY_CERT)
     */
    public CertValidation verifyCert(String certId) {
        return verifyCert(certId, false, false, null);
    }

    /**
     * Перевіряє сертифікат з кешу (метод VERIFY_CERT)
     *
     * @param certId       ідентифікатор сертифіката
     * @param useOcsp      перевірити статус за OCSP
     * @param useCrl       перевірити статус за СВС
     * @param validateTime час перевірки (перевірка за СВС) або null
     */
    public CertValidation verifyCert(String certId, boolean useOcsp, boolean useCrl, Instant validateTime) {
        return verifyCert(certId, useOcsp, useCrl, validateTime, false);
    }

    /**
     * Перевіряє сертифікат з кешу (метод VERIFY_CERT)
     *
     * @param certId           ідентифікатор сертифіката
     * @param useOcsp          перевірити статус за OCSP
     * @param useCrl           перевірити статус за СВС
     * @param validateTime     час перевірки (перевірка за СВС) або null
     * @param checkTrustedRoot ланцюжок сертифіката має закінчуватися довіреним кореневим сертифікатом
     *                         (інакше помилка CERT_NOT_TRUSTED)
     */
    public CertValidation verifyCert(String certId, boolean useOcsp, boolean useCrl, Instant validateTime, boolean checkTrustedRoot) {
        CertVerifyParams parameters = new CertVerifyParams(null, certId, validationType(useOcsp, useCrl, validateTime), Util.timeString(validateTime),
                checkTrustedRoot ? Boolean.TRUE : null);
        return call(requestObject("VERIFY_CERT", parameters), CertValidation.class);
    }

    /**
     * Статус сертифіката за OCSP (метод CERT_STATUS_BY_OCSP)
     *
     * @param url          адреса OCSP-сервера
     * @param issuerCertId ідентифікатор сертифіката видавця
     * @param serialNumber серійний номер сертифіката (hex)
     */
    public ValidateByOcspInfo getCertByOcsp(String url, String issuerCertId, String serialNumber) {
        return getCertStatusByOcsp(new OcspRequestParams(serialNumber).setUrl(url).setIssuerCertId(issuerCertId));
    }

    /**
     * Статус сертифіката за OCSP (метод CERT_STATUS_BY_OCSP) з усіма параметрами
     */
    public ValidateByOcspInfo getCertStatusByOcsp(OcspRequestParams parameters) {
        return call(requestObject("CERT_STATUS_BY_OCSP", parameters), ValidateByOcspInfo.class);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  CRLs
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * @return інформація про СВС з кешу з переліком скасованих сертифікатів (метод CRL_INFO)
     */
    public CrlInfo getCrlInfo(String crlId) {
        return getCrlInfo(crlId, true);
    }

    /**
     * @param crlId            ідентифікатор СВС
     * @param showRevokedCerts повернути перелік скасованих сертифікатів
     * @return інформація про СВС з кешу (метод CRL_INFO)
     */
    public CrlInfo getCrlInfo(String crlId, boolean showRevokedCerts) {
        checkInit();

        return call(request("CRL_INFO", p -> {
            p.name("crlId").value(crlId);
            p.name("showRevokedCerts").value(showRevokedCerts);
        }), CrlInfo.class);
    }

    /**
     * @param bytes СВС
     * @return інформація про СВС (метод CRL_INFO)
     */
    public CrlInfo getCrlInfo(byte[] bytes) {
        return getCrlInfo(bytes, true);
    }

    /**
     * @param bytes            СВС
     * @param showRevokedCerts повернути перелік скасованих сертифікатів
     * @return інформація про СВС (метод CRL_INFO)
     */
    public CrlInfo getCrlInfo(byte[] bytes, boolean showRevokedCerts) {
        return call(request("CRL_INFO", p -> {
            writeBase64(p, "bytes", bytes);
            p.name("showRevokedCerts").value(showRevokedCerts);
        }), CrlInfo.class);
    }

    /**
     * Додає СВС до кешу (назавжди) (метод ADD_CRL)
     */
    public AddedCrl importCrl(byte[] crl) {
        return importCrl(crl, true);
    }

    /**
     * Додає СВС до кешу (метод ADD_CRL)
     *
     * @param permanent зберегти у файлі кешу
     */
    public AddedCrl importCrl(byte[] crl, boolean permanent) {
        checkInit();

        return call(request("ADD_CRL", p -> {
            writeBase64(p, "bytes", crl);
            p.name("permanent").value(permanent);
        }), AddedCrl.class);
    }

    /**
     * Видаляє СВС з кешу (назавжди) (метод REMOVE_CRL)
     */
    public void removeCrl(String crlId) {
        removeCrl(crlId, true);
    }

    /**
     * Видаляє СВС з кешу (метод REMOVE_CRL)
     *
     * @param permanent видалити також файл з кешу
     */
    public void removeCrl(String crlId, boolean permanent) {
        checkInit();

        call(request("REMOVE_CRL", p -> {
            p.name("crlId").value(crlId);
            p.name("permanent").value(permanent);
        }));
    }

    /**
     * Видаляє СВС, які потрапили до кешу з перевірених підписів (метод REMOVE_CRL)
     */
    public void removeTemporaryCrls() {
        checkInit();

        call(request("REMOVE_CRL"));
    }

    /**
     * Перелік СВС кешу (метод LIST_CRLS)
     *
     * @param showCrlInfos повернути інформацію про СВС, а не лише ідентифікатори
     * @param offset       починаючи з цього номера, перший - 0
     * @param pageSize     не більше стількох або null - усі
     */
    public CrlsList listCrls(boolean showCrlInfos, int offset, Integer pageSize) {
        checkInit();

        return call(request("LIST_CRLS", p -> {
            p.name("showCrlInfos").value(showCrlInfos);
            p.name("offset").value(offset);
            p.name("pageSize").value(pageSize);
        }), CrlsList.class);
    }

    /**
     * @return інформація про всі СВС кешу (метод LIST_CRLS)
     */
    public List<CrlInfo> getAllCrls() {
        return getAllCrls(true, 0, null);
    }

    /**
     * @param showCrlInfos повернути інформацію про СВС
     * @param offset       зсув
     * @param pageSize     розмір сторінки або null
     * @return інформація про СВС кешу (метод LIST_CRLS)
     */
    public List<CrlInfo> getAllCrls(boolean showCrlInfos, int offset, Integer pageSize) {
        return Util.list(listCrls(showCrlInfos, offset, pageSize).crlInfos());
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  CSR
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * @return запит на сертифікат для вибраного ключа (метод GET_CSR)
     */
    public byte[] getCsr() {
        return getCsr((SignAlgo) null);
    }

    /**
     * @param signAlgo алгоритм підпису запиту або null
     * @return запит на сертифікат для вибраного ключа (метод GET_CSR)
     */
    public byte[] getCsr(SignAlgo signAlgo) {
        CsrParams parameters = new CsrParams();
        return getCsr(signAlgo != null ? parameters.setSignAlgo(signAlgo) : parameters);
    }

    /**
     * @return запит на сертифікат для вибраного ключа (метод GET_CSR) з усіма параметрами
     */
    public byte[] getCsr(CsrParams parameters) {
        return callForBytes(requestObject("GET_CSR", parameters));
    }

    /**
     * @param csr запит на сертифікат
     * @return результат перевірки запиту (метод VERIFY_CSR)
     */
    public VerifyCsrInfo verifyCsr(byte[] csr) {
        return call(request("VERIFY_CSR", p -> writeBase64(p, "bytes", csr)), VerifyCsrInfo.class);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Digest, random
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * @return геш даних (метод DIGEST)
     */
    public byte[] getDigest(byte[] bytes, HashAlgo hashAlgo) {
        return getDigest(bytes, hashAlgo, null);
    }

    /**
     * @param bytes    дані
     * @param hashAlgo алгоритм гешування або null
     * @param signAlgo алгоритм підпису (визначає алгоритм гешування) або null
     * @return геш даних (метод DIGEST)
     */
    public byte[] getDigest(byte[] bytes, HashAlgo hashAlgo, SignAlgo signAlgo) {
        return digest(DataSource.ofBytes(bytes), hashAlgo, signAlgo, null).bytes();
    }

    /**
     * @return геш файлу (метод DIGEST)
     */
    public byte[] getFileDigest(String file, HashAlgo hashAlgo) {
        return getFileDigest(file, hashAlgo, null);
    }

    /**
     * @param file     ім'я файлу
     * @param hashAlgo алгоритм гешування або null
     * @param signAlgo алгоритм підпису (визначає алгоритм гешування) або null
     * @return геш файлу (метод DIGEST)
     */
    public byte[] getFileDigest(String file, HashAlgo hashAlgo, SignAlgo signAlgo) {
        return digest(DataSource.ofFile(file), hashAlgo, signAlgo, null).bytes();
    }

    /**
     * Геш даних (метод DIGEST): за алгоритмом гешування або за алгоритмом підпису. Для ML-DSA з signerKey результат -
     * представлення повідомлення (mu), яке підписує ключ
     *
     * @param data      дані
     * @param hashAlgo  алгоритм гешування або null
     * @param signAlgo  алгоритм підпису або null
     * @param signerKey відкритий ключ підписувача або null
     */
    public DigestInfo digest(DataSource data, HashAlgo hashAlgo, SignAlgo signAlgo, SignerPublicKey signerKey) {
        return call(requestObject("DIGEST", new DigestParams(hashAlgo != null ? hashAlgo.oid() : null,
                signAlgo != null ? signAlgo.oid() : null, signerKey, data.bytes, data.file, data.ptr, data.size)), DigestInfo.class);
    }

    /**
     * @param length кількість байтів
     * @return випадкові байти (метод RANDOM_BYTES)
     */
    public byte[] getRandomBytes(int length) {
        checkInit();

        return callForBytes(request("RANDOM_BYTES", p -> p.name("length").value(length)));
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Encrypt, decrypt
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Зашифровує дані для отримувачів (метод ENCRYPT) алгоритмом Калина-256; KDF вибирає бібліотека за ключем кожного
     * отримувача
     *
     * @param plain           дані
     * @param recipientsCerts ідентифікатори сертифікатів отримувачів
     */
    public byte[] encrypt(byte[] plain, List<String> recipientsCerts) {
        return encrypt(plain, recipientsCerts, "1.2.804.2.1.1.1.1.1.3.3.2", null);
    }

    /**
     * Зашифровує дані для отримувачів (метод ENCRYPT).
     * ГОСТ 28147 з KDF ГОСТ 34.311: encryptionAlgo = "1.2.804.2.1.1.1.1.1.1.3", kdfAlgo = "1.2.804.2.1.1.1.1.3.4";
     * Калина-256 з KDF Купина-256: encryptionAlgo = "1.2.804.2.1.1.1.1.1.3.3.2", kdfAlgo = "1.2.804.2.1.1.1.1.3.7"
     *
     * @param plain           дані
     * @param recipientsCerts ідентифікатори сертифікатів отримувачів
     * @param encryptionAlgo  OID алгоритму шифрування
     * @param kdfAlgo         OID алгоритму KDF; null - його вибирає бібліотека за ключем кожного отримувача, тож
     *                        ключі отримувачів можуть бути різних алгоритмів
     */
    public byte[] encrypt(byte[] plain, List<String> recipientsCerts, String encryptionAlgo, String kdfAlgo) {
        List<EncryptRecipient> recipients = new ArrayList<>();
        for (String certId : recipientsCerts)
            recipients.add(new EncryptRecipient(certId).setKdfAlgo(kdfAlgo));

        ContentToEncrypt content = ContentToEncrypt.ofBytes(plain).setEncryptionAlgo(encryptionAlgo);
        byte[] bytes = encrypt(new EncryptParams(content, recipients)).bytes();
        if (bytes == null)
            throw UapkiException.unexpectedResponse(null);
        return bytes;
    }

    /**
     * Зашифровує дані для отримувачів (метод ENCRYPT) з усіма параметрами
     */
    public EncryptResult encrypt(EncryptParams parameters) {
        checkInit();

        return call(requestObject("ENCRYPT", parameters), EncryptResult.class);
    }

    /**
     * Розшифровує дані вибраним ключем (метод DECRYPT)
     */
    public DecryptedData decrypt(byte[] bytes) {
        return decrypt(DataSource.ofBytes(bytes), null, null);
    }

    /**
     * Розшифровує дані вибраним ключем (метод DECRYPT)
     *
     * @param envelope зашифровані дані
     * @param options  параметри або null
     * @param output   куди записати розшифроване або null - воно в полі content.bytes результату
     * @throws UapkiException якщо бракує сертифіката, він є в {@link UapkiException#getDetails()}
     */
    public DecryptedData decrypt(DataSource envelope, DecryptOptions options, DataOutput output) {
        if (options != null && options.noDecrypt)
            checkInit();
        else
            checkStorage();

        return call(requestObject("DECRYPT", new DecryptParams(envelope.bytes, envelope.file, envelope.ptr, envelope.size, output, options)),
                DecryptedData.class);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  ASN.1
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Розкодовує елементи ASN.1 (метод ASN1_DECODE); результат - у тому самому порядку
     *
     * @param encoded елементи (DER)
     */
    public List<Asn1Item> asn1Decode(List<byte[]> encoded) {
        List<Asn1Bytes> items = encoded.stream().map(Asn1Bytes::new).toList();
        Asn1Decoded ret = call(requestObject("ASN1_DECODE", new Asn1Items<>(items)), Asn1Decoded.class);
        return Util.list(ret.decoded()).stream().map(Asn1Item::fromJson).toList();
    }

    /**
     * Кодує елементи ASN.1 (метод ASN1_ENCODE) типів BOOLEAN, INTEGER, OCTET_STRING, NULL, OID, UTF8_STRING,
     * PRINTABLE_STRING, IA5_STRING, UTC_TIME, GENERALIZED_TIME
     *
     * @return закодоване - у тому самому порядку, null - не закодовано
     */
    public List<byte[]> asn1Encode(List<Asn1Item> items) {
        List<Asn1Item.Raw> raw = items.stream().map(Asn1Item::toJson).toList();
        List<byte[]> encoded = new ArrayList<>();
        for (Asn1EncodedItem item : Util.list(this.<Asn1Encoded>call(requestObject("ASN1_ENCODE", new Asn1Items<>(raw)), Asn1Encoded.class).encoded()))
            encoded.add(item.error() ? null : item.bytes());
        return encoded;
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  MODIFY_CMS
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Модифікація PKCS#7-підпису без зміни значень підписів (метод MODIFY_CMS): додавання
     *
     * @param cmsBytes PKCS#7-підпис
     * @param add      що додати або null
     */
    public ModifyCmsResult modifyCms(byte[] cmsBytes, AddSignature add) {
        return modifyCms(cmsBytes, add, null, null);
    }

    /**
     * Модифікація PKCS#7-підпису без зміни значень підписів (метод MODIFY_CMS): спочатку виконується
     * видалення (remove), потім додавання (add). Якщо щось додано або видалено, новий PKCS#7-підпис
     * повертається в {@link ModifyCmsResult#bytes()}
     *
     * @param cmsBytes PKCS#7-підпис
     * @param add      що додати або null
     * @param remove   що видалити або null
     * @param options  що повернути або null
     */
    public ModifyCmsResult modifyCms(byte[] cmsBytes, AddSignature add, ModifyCmsRemove remove, ModifyCmsOptions options) {
        ModifyCmsParameters parameters = new ModifyCmsParameters()
                .setBytes(cmsBytes)
                .setAdd(add)
                .setRemove(remove)
                .setOptions(options);
        return call(requestObject("MODIFY_CMS", parameters), ModifyCmsResult.class);
    }

    /**
     * Додати до PKCS#7-підпису підпис і/або сертифікати, а також отримати контент, сертифікати, СВС (метод MODIFY_CMS)
     *
     * @param cmsBytes                PKCS#7-підпис
     * @param addSignatureBytes       PKCS#7-підпис, перший підпис якого додається, або null
     * @param addCertificates         сертифікати, які додаються, або null
     * @param returnContent           повернути контент
     * @param returnCerts             повернути сертифікати
     * @param returnCrls              повернути СВС
     * @param returnEncodedSignerInfo повернути DER-кодовані структури SignerInfo
     */
    public ModifyCmsResult modifyCms(byte[] cmsBytes, byte[] addSignatureBytes, List<byte[]> addCertificates,
                                     boolean returnContent, boolean returnCerts, boolean returnCrls, boolean returnEncodedSignerInfo) {
        AddSignature add = (addSignatureBytes != null || (addCertificates != null && !addCertificates.isEmpty()))
                ? new AddSignature().setBytes(addSignatureBytes).setCertificates(addCertificates)
                : null;
        ModifyCmsOptions options = new ModifyCmsOptions()
                .setReturnContent(returnContent)
                .setReturnCerts(returnCerts)
                .setReturnCrls(returnCrls)
                .setReturnEncodedSignerInfo(returnEncodedSignerInfo);
        return modifyCms(cmsBytes, add, null, options);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  AUGMENT_CMS
    // ---------------------------------------------------------------------------------------------------------------

    private static String augmentFormat(SignatureFormat format) {
        if (format != SignatureFormat.CADES_T && format != SignatureFormat.CADES_B_LT && format != SignatureFormat.CADES_B_LTA)
            throw new IllegalArgumentException("AUGMENT_CMS: CAdES-T, CAdES-B-LT or CAdES-B-LTA");
        return format.value();
    }

    /**
     * Розширює CAdES-підпис до CAdES-T, CAdES-B-LT або CAdES-B-LTA (метод AUGMENT_CMS). Якщо перевірка не дала
     * TOTAL-VALID, результат не має bytes, errorCode - NOT_ALLOWED, а signatureInfos пояснюють чому
     *
     * @param signature       PKCS#7-підпис
     * @param content         дані зовнішнього підпису (або їх геш з isDigest), null для підпису з даними
     * @param format          CADES_T, CADES_B_LT або CADES_B_LTA
     * @param options         параметри або null
     * @param signerInfoIndex індекс підпису або null (усі підписи)
     * @param isDigest        content містить геш даних
     */
    public AugmentResult augmentCms(byte[] signature, byte[] content, SignatureFormat format, AugmentOptions options,
                                    Integer signerInfoIndex, boolean isDigest) {
        return augmentRequest(new AugmentParams(SignedData.of(signature, content, isDigest, null), augmentFormat(format), signerInfoIndex, options));
    }

    /**
     * Розширює CAdES-підпис (метод AUGMENT_CMS)
     *
     * @see #augmentCms(byte[], byte[], SignatureFormat, AugmentOptions, Integer, boolean)
     */
    public AugmentResult augmentCms(byte[] signature, byte[] content, SignatureFormat format) {
        return augmentCms(signature, content, format, null, null, false);
    }

    /**
     * Розширює зовнішній підпис за файлом даних (бібліотека читає файл блоками; метод AUGMENT_CMS)
     *
     * @see #augmentCms(byte[], byte[], SignatureFormat, AugmentOptions, Integer, boolean)
     */
    public AugmentResult augmentCmsDetached(byte[] signature, String contentFile, SignatureFormat format,
                                            AugmentOptions options, Integer signerInfoIndex) {
        return augmentRequest(new AugmentParams(SignedData.ofFile(signature, contentFile), augmentFormat(format), signerInfoIndex, options));
    }

    /**
     * Розширює зовнішній підпис за даними в пам'яті процесу (без копій і base64; метод AUGMENT_CMS)
     *
     * @see #augmentCms(byte[], byte[], SignatureFormat, AugmentOptions, Integer, boolean)
     */
    public AugmentResult augmentCmsDetached(byte[] signature, Pointer content, long size, SignatureFormat format,
                                            AugmentOptions options, Integer signerInfoIndex) {
        return augmentRequest(new AugmentParams(SignedData.ofMemory(signature, content, size), augmentFormat(format), signerInfoIndex, options));
    }

    private AugmentResult augmentRequest(AugmentParams parameters) {
        return augmentResult(requestObject("AUGMENT_CMS", parameters));
    }

    private AugmentResult augmentResult(String request) {
        Json.Response response = response(request);
        AugmentResult result = response.result(AugmentResult.class);
        //  With a report on the signatures the error is that they are not valid: the report tells why
        if (result == null || result.signatureInfos() == null)
            response.throwOnError();
        if (result == null)
            throw UapkiException.unexpectedResponse(null);
        return result.withErrorCode(response.errorCode);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Sign
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Підписує дані вибраним ключем: підпис для кожного з sources (метод SIGN)
     *
     * @throws UapkiException якщо бракує сертифіката або СВС, вони є в {@link UapkiException#getDetails()}
     */
    public SignResult sign(List<SignSource> sources, SignParams parameters) {
        List<JsonObject> dataTbs = new ArrayList<>();
        for (int i = 0; i < sources.size(); i++) {
            JsonObject tbs = Json.gson.toJsonTree(sources.get(i)).getAsJsonObject();
            tbs.addProperty("id", Integer.toString(i));
            dataTbs.add(tbs);
        }

        SignResult result = call(requestObject("SIGN", new SignRequest(parameters.signParams, parameters.options, dataTbs)), SignResult.class);
        if (result.signatures().size() != sources.size())
            throw UapkiException.unexpectedResponse(null);

        List<SignedDocument> signatures = new ArrayList<>(result.signatures());
        signatures.sort(Comparator.comparingInt(it -> Integer.parseInt(it.id())));
        return new SignResult(result.digestAlgoOid(), result.signerCertId(), signatures);
    }

    private List<byte[]> signForBytes(List<SignSource> sources, SignAlgo algo, SignatureFormat signFormat, boolean detachedData,
                                      boolean includeCert, boolean ignoreCertStatus, boolean checkTrustedRoot) {
        SignParams parameters = new SignParams(algo)
                .setSignatureFormat(signFormat)
                .setDetachedData(detachedData)
                .setIncludeCert(includeCert)
                .setIgnoreCertStatus(ignoreCertStatus)
                .setCheckTrustedRoot(checkTrustedRoot);
        return sign(sources, parameters).signatures().stream().map(SignedDocument::bytes).toList();
    }

    /**
     * Підписує дані вибраним ключем (метод SIGN) з сертифікатом у підписі
     *
     * @param datas        дані
     * @param algo         алгоритм підпису
     * @param signFormat   формат підпису
     * @param detachedData підпис без інкапсуляції даних
     * @return підписи
     */
    public List<byte[]> sign(List<byte[]> datas, SignAlgo algo, SignatureFormat signFormat, boolean detachedData) {
        return sign(datas, algo, signFormat, detachedData, true, false, false);
    }

    /**
     * Підписує дані вибраним ключем (метод SIGN)
     *
     * @param datas            дані
     * @param algo             алгоритм підпису
     * @param signFormat       формат підпису
     * @param detachedData     підпис без інкапсуляції даних
     * @param includeCert      включити сертифікат підписувача
     * @param ignoreCertStatus не перевіряти статус сертифіката підписувача
     * @return підписи
     */
    public List<byte[]> sign(List<byte[]> datas, SignAlgo algo, SignatureFormat signFormat, boolean detachedData,
                             boolean includeCert, boolean ignoreCertStatus) {
        return sign(datas, algo, signFormat, detachedData, includeCert, ignoreCertStatus, false);
    }

    /**
     * Підписує дані або геші вибраним ключем (метод SIGN)
     *
     * @param datas            дані (або геші, якщо isDigest)
     * @param algo             алгоритм підпису
     * @param signFormat       формат підпису
     * @param detachedData     підпис без інкапсуляції даних
     * @param includeCert      включити сертифікат підписувача
     * @param ignoreCertStatus не перевіряти статус сертифіката підписувача
     * @param isDigest         у datas знаходяться геші
     * @return підписи
     */
    public List<byte[]> sign(List<byte[]> datas, SignAlgo algo, SignatureFormat signFormat, boolean detachedData,
                             boolean includeCert, boolean ignoreCertStatus, boolean isDigest) {
        return sign(datas, algo, signFormat, detachedData, includeCert, ignoreCertStatus, isDigest, false);
    }

    /**
     * Підписує дані або геші вибраним ключем (метод SIGN)
     *
     * @param datas            дані (або геші, якщо isDigest)
     * @param algo             алгоритм підпису
     * @param signFormat       формат підпису
     * @param detachedData     підпис без інкапсуляції даних
     * @param includeCert      включити сертифікат підписувача
     * @param ignoreCertStatus не перевіряти статус сертифіката підписувача
     * @param isDigest         у datas знаходяться геші
     * @param checkTrustedRoot під час перевірки статусу ланцюжок сертифіката підписувача має закінчуватися
     *                         довіреним кореневим сертифікатом (інакше помилка CERT_NOT_TRUSTED)
     * @return підписи
     */
    public List<byte[]> sign(List<byte[]> datas, SignAlgo algo, SignatureFormat signFormat, boolean detachedData,
                             boolean includeCert, boolean ignoreCertStatus, boolean isDigest, boolean checkTrustedRoot) {
        List<SignSource> sources = datas.stream().map(it -> isDigest ? SignSource.ofDigest(it) : SignSource.ofBytes(it)).toList();
        return signForBytes(sources, algo, signFormat, detachedData, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    /**
     * Підписує файли вибраним ключем без інкапсуляції даних, з сертифікатом у підписі (метод SIGN)
     *
     * @see #signDetached(List, SignAlgo, SignatureFormat, boolean, boolean)
     */
    public List<byte[]> signFilesDetached(String[] files, SignAlgo algo, SignatureFormat signFormat) {
        return signFilesDetached(files, algo, signFormat, true, false);
    }

    /**
     * Підписує файли вибраним ключем без інкапсуляції даних (метод SIGN)
     *
     * @see #signDetached(List, SignAlgo, SignatureFormat, boolean, boolean)
     */
    public List<byte[]> signFilesDetached(String[] files, SignAlgo algo, SignatureFormat signFormat,
                                          boolean includeCert, boolean ignoreCertStatus) {
        return signFilesDetached(files, algo, signFormat, includeCert, ignoreCertStatus, false);
    }

    /**
     * Підписує файли вибраним ключем без інкапсуляції даних (метод SIGN)
     *
     * @see #signDetached(List, SignAlgo, SignatureFormat, boolean, boolean, boolean)
     */
    public List<byte[]> signFilesDetached(String[] files, SignAlgo algo, SignatureFormat signFormat,
                                          boolean includeCert, boolean ignoreCertStatus, boolean checkTrustedRoot) {
        List<SignSource> sources = new ArrayList<>();
        for (String file : files)
            sources.add(SignSource.ofFile(file));
        return signDetached(sources, algo, signFormat, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    /**
     * Підписує файли або дані в пам'яті вибраним ключем без інкапсуляції даних, одним викликом SIGN.
     * Файли бібліотека читає блоками, дані в пам'яті гешує на місці; нічого не записується на диск.
     * Підпис з інкапсуляцією даних викликач складає сам, якщо потрібен: дані не входять у підписані
     * атрибути, тож вкладання їх у підпис значення підпису не змінює
     *
     * @param sources          файли або дані в пам'яті ({@link SignSource})
     * @param algo             алгоритм підпису
     * @param signFormat       формат підпису
     * @param includeCert      включити сертифікат підписувача
     * @param ignoreCertStatus не перевіряти статус сертифіката підписувача
     * @return підписи в порядку sources
     */
    public List<byte[]> signDetached(List<SignSource> sources, SignAlgo algo, SignatureFormat signFormat,
                                     boolean includeCert, boolean ignoreCertStatus) {
        return signDetached(sources, algo, signFormat, includeCert, ignoreCertStatus, false);
    }

    /**
     * Підписує файли або дані в пам'яті вибраним ключем без інкапсуляції даних, одним викликом SIGN
     *
     * @param sources          файли або дані в пам'яті ({@link SignSource})
     * @param algo             алгоритм підпису
     * @param signFormat       формат підпису
     * @param includeCert      включити сертифікат підписувача
     * @param ignoreCertStatus не перевіряти статус сертифіката підписувача
     * @param checkTrustedRoot під час перевірки статусу ланцюжок сертифіката підписувача має закінчуватися
     *                         довіреним кореневим сертифікатом (інакше помилка CERT_NOT_TRUSTED)
     * @return підписи в порядку sources
     * @see #signDetached(List, SignAlgo, SignatureFormat, boolean, boolean)
     */
    public List<byte[]> signDetached(List<SignSource> sources, SignAlgo algo, SignatureFormat signFormat,
                                     boolean includeCert, boolean ignoreCertStatus, boolean checkTrustedRoot) {
        return signForBytes(sources, algo, signFormat, true, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Verify
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Перевіряє підпис (метод VERIFY, повна перевірка)
     *
     * @param signature PKCS#7-підпис
     * @param content   дані (для підпису без інкапсуляції даних) або null
     */
    public ValidationResult verify(byte[] signature, byte[] content) {
        return verify(signature, content, "FULL");
    }

    /**
     * Перевіряє підпис (метод VERIFY). Якщо в результаті є інформація про підписи, вона повертається навіть
     * за ненульового коду помилки
     *
     * @param signature      PKCS#7-підпис
     * @param content        дані (для підпису без інкапсуляції даних) або null
     * @param validationType тип перевірки ("FULL", "CHAIN", "STRUCT")
     */
    public ValidationResult verify(byte[] signature, byte[] content, String validationType) {
        return verify(signature, content, new ValidationOptions(validationType));
    }

    /**
     * Перевіряє підпис (метод VERIFY) з усіма параметрами options
     *
     * @param signature PKCS#7-підпис
     * @param content   дані (для підпису без інкапсуляції даних) або null
     * @param options   параметри перевірки
     */
    public ValidationResult verify(byte[] signature, byte[] content, ValidationOptions options) {
        return verify(signature, content, options, false, null);
    }

    /**
     * Перевіряє підпис (метод VERIFY) з усіма параметрами
     *
     * @param signature     PKCS#7-підпис
     * @param content       дані (для підпису без інкапсуляції даних) або null
     * @param options       параметри перевірки
     * @param isDigest      content містить геш даних
     * @param returnContent повернути дані підпису в результаті; null - за замовчуванням бібліотеки
     */
    public ValidationResult verify(byte[] signature, byte[] content, ValidationOptions options, boolean isDigest, Boolean returnContent) {
        return verify(signature, content, options, isDigest, returnContent, null);
    }

    /**
     * Перевіряє підпис з усіма параметрами методу VERIFY
     *
     * @param signature     PKCS#7-підпис
     * @param content       дані (для підпису без інкапсуляції даних) або null
     * @param options       параметри перевірки
     * @param isDigest      content містить геш даних
     * @param returnContent повернути дані підпису в результаті; null - за замовчуванням бібліотеки
     * @param digestAlgo    алгоритм гешу з isDigest; null - за його довжиною
     */
    public ValidationResult verify(byte[] signature, byte[] content, ValidationOptions options, boolean isDigest, Boolean returnContent,
                                   HashAlgo digestAlgo) {
        return verifyRequest(new VerifyParams(SignedData.of(signature, content, isDigest, digestAlgo), options, returnContent));
    }

    private ValidationResult verifyRequest(Object parameters) {
        Json.Response response = response(requestObject("VERIFY", parameters));
        ValidationResult result = response.result(ValidationResult.class);
        //  With a report on the signatures the error is only that they are not valid: the report tells it
        if (result == null || result.signatureInfos() == null)
            response.throwOnError();
        if (result == null)
            throw UapkiException.unexpectedResponse(null);
        return result;
    }

    /**
     * Перевіряє значення підпису (формат RAW: без CMS) відкритим ключем підписувача (метод VERIFY)
     *
     * @param data       дані або їхній геш ({@link SignSource#ofDigest})
     * @param signature  значення підпису
     * @param signAlgo   алгоритм підпису
     * @param signerKey  відкритий ключ підписувача
     * @param digestAlgo лише для RSASSA-PSS: алгоритм гешування; null - SHA-256
     * @return "VALID", "INVALID" або "FAILED" (не перевірено)
     */
    public String verifyRaw(SignSource data, byte[] signature, SignAlgo signAlgo, SignerPublicKey signerKey, HashAlgo digestAlgo) {
        RawVerifyParams parameters = new RawVerifyParams(new SignedData(signature, data.bytes, data.file, data.ptr, data.size, data.isDigest, null),
                new RawSignParams(signAlgo.oid(), digestAlgo != null ? digestAlgo.oid() : null), signerKey);
        return this.<RawVerifyResult>call(requestObject("VERIFY", parameters), RawVerifyResult.class).statusSignature();
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними в пам'яті процесу (метод VERIFY, повна перевірка)
     *
     * @see #verifyDetached(byte[], Pointer, long, String)
     */
    public ValidationResult verifyDetached(byte[] signature, Pointer content, long size) {
        return verifyDetached(signature, content, size, "FULL");
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними в пам'яті процесу (метод VERIFY). Бібліотека гешує
     * дані на місці: без копій і Base64, один виклик, дані у відповіді не повертаються.
     * Для підпису з інкапсуляцією даних викликач може передати підпис без даних, а дані - вказівником
     * (наприклад, у відображений у пам'ять файл підпису)
     *
     * @param signature      PKCS#7-підпис без інкапсуляції даних
     * @param content        адреса даних, наприклад з {@code MemorySegment.address()}; пам'ять має бути
     *                       доступна до кінця виклику
     * @param size           розмір даних
     * @param validationType тип перевірки ("FULL", "CHAIN", "STRUCT")
     */
    public ValidationResult verifyDetached(byte[] signature, Pointer content, long size, String validationType) {
        return verifyDetached(signature, content, size, new ValidationOptions(validationType));
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними в пам'яті процесу (метод VERIFY) з усіма параметрами options
     *
     * @see #verifyDetached(byte[], Pointer, long, String)
     */
    public ValidationResult verifyDetached(byte[] signature, Pointer content, long size, ValidationOptions options) {
        return verifyRequest(new VerifyParams(SignedData.ofMemory(signature, content, size), options, false));
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними від position до limit прямого буфера
     * (метод VERIFY, повна перевірка)
     *
     * @see #verifyDetached(byte[], ByteBuffer, String)
     */
    public ValidationResult verifyDetached(byte[] signature, ByteBuffer content) {
        return verifyDetached(signature, content, "FULL");
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними від position до limit прямого буфера, наприклад
     * {@code FileChannel.map(...)} (метод VERIFY). Бібліотека гешує дані на місці
     *
     * @param signature      PKCS#7-підпис без інкапсуляції даних
     * @param content        прямий буфер із даними
     * @param validationType тип перевірки ("FULL", "CHAIN", "STRUCT")
     */
    public ValidationResult verifyDetached(byte[] signature, ByteBuffer content, String validationType) {
        return verifyDetached(signature, content, new ValidationOptions(validationType));
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за даними прямого буфера (метод VERIFY) з усіма параметрами options
     *
     * @see #verifyDetached(byte[], ByteBuffer, String)
     */
    public ValidationResult verifyDetached(byte[] signature, ByteBuffer content, ValidationOptions options) {
        try {
            return verifyDetached(signature, Util.address(content), content.remaining(), options);
        } finally {
            Reference.reachabilityFence(content);
        }
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за файлом даних (метод VERIFY, повна перевірка)
     *
     * @see #verifyDetached(byte[], String, String)
     */
    public ValidationResult verifyDetached(byte[] signature, String contentFile) {
        return verifyDetached(signature, contentFile, "FULL");
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за файлом даних (метод VERIFY). Бібліотека читає файл блоками;
     * один виклик, нічого не записується на диск
     *
     * @param signature      PKCS#7-підпис без інкапсуляції даних
     * @param contentFile    файл даних
     * @param validationType тип перевірки ("FULL", "CHAIN", "STRUCT")
     */
    public ValidationResult verifyDetached(byte[] signature, String contentFile, String validationType) {
        return verifyDetached(signature, contentFile, new ValidationOptions(validationType));
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за файлом даних (метод VERIFY) з усіма параметрами options
     *
     * @see #verifyDetached(byte[], String, String)
     */
    public ValidationResult verifyDetached(byte[] signature, String contentFile, ValidationOptions options) {
        return verifyRequest(new VerifyParams(SignedData.ofFile(signature, contentFile), options, false));
    }

    /**
     * Перевіряє підпис з типом валідації "FULL-ETSI" і політикою за замовчуванням ("UkraineDefault"): звіт зі
     * статусами ETSI EN 319 102-1 у структурі ETSI TS 119 102-2
     *
     * @param signature PKCS#7-підпис
     * @param content   дані для підпису без інкапсуляції даних, інакше null
     */
    public EtsiValidationResult verifyEtsi(byte[] signature, byte[] content) {
        return verifyEtsi(signature, content, (String) null);
    }

    /**
     * Перевіряє підпис з типом валідації "FULL-ETSI" і передвстановленою політикою
     *
     * @param signature  PKCS#7-підпис
     * @param content    дані для підпису без інкапсуляції даних, інакше null
     * @param policyName назва політики: "UkraineDefault", "EtsiStrict"
     */
    public EtsiValidationResult verifyEtsi(byte[] signature, byte[] content, String policyName) {
        return verifyEtsi(signature, content, policyName, null);
    }

    /**
     * @param signerInfoIndex індекс підпису (перший - 0) або null (усі підписи)
     * @see #verifyEtsi(byte[], byte[], String)
     */
    public EtsiValidationResult verifyEtsi(byte[] signature, byte[] content, String policyName, Integer signerInfoIndex) {
        return verifyEtsi(SignedData.of(signature, content, false, null), policyName, signerInfoIndex);
    }

    /**
     * Перевіряє підпис з типом валідації "FULL-ETSI" і політикою, заданою значеннями (у звіті - "custom")
     *
     * @param signature PKCS#7-підпис
     * @param content   дані для підпису без інкапсуляції даних, інакше null
     * @param policy    значення політики
     */
    public EtsiValidationResult verifyEtsi(byte[] signature, byte[] content, ValidationPolicy policy) {
        return verifyEtsi(signature, content, policy, null);
    }

    /**
     * @param signerInfoIndex індекс підпису (перший - 0) або null (усі підписи)
     * @see #verifyEtsi(byte[], byte[], ValidationPolicy)
     */
    public EtsiValidationResult verifyEtsi(byte[] signature, byte[] content, ValidationPolicy policy, Integer signerInfoIndex) {
        return verifyEtsi(SignedData.of(signature, content, false, null), policy, signerInfoIndex);
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за файлом даних з типом валідації "FULL-ETSI" і передвстановленою
     * політикою (null - за замовчуванням). Бібліотека читає файл блоками
     */
    public EtsiValidationResult verifyEtsiDetached(byte[] signature, String contentFile, String policyName) {
        return verifyEtsiDetached(signature, contentFile, policyName, null);
    }

    /**
     * @param signerInfoIndex індекс підпису (перший - 0) або null (усі підписи)
     * @see #verifyEtsiDetached(byte[], String, String)
     */
    public EtsiValidationResult verifyEtsiDetached(byte[] signature, String contentFile, String policyName, Integer signerInfoIndex) {
        return verifyEtsi(SignedData.ofFile(signature, contentFile), policyName, signerInfoIndex);
    }

    /**
     * Перевіряє підпис без інкапсуляції даних за файлом даних з типом валідації "FULL-ETSI" і політикою,
     * заданою значеннями
     */
    public EtsiValidationResult verifyEtsiDetached(byte[] signature, String contentFile, ValidationPolicy policy) {
        return verifyEtsiDetached(signature, contentFile, policy, null);
    }

    /**
     * @param signerInfoIndex індекс підпису (перший - 0) або null (усі підписи)
     * @see #verifyEtsiDetached(byte[], String, ValidationPolicy)
     */
    public EtsiValidationResult verifyEtsiDetached(byte[] signature, String contentFile, ValidationPolicy policy, Integer signerInfoIndex) {
        return verifyEtsi(SignedData.ofFile(signature, contentFile), policy, signerInfoIndex);
    }

    private volatile String etsiProofOfExistenceTime;

    /**
     * Час ("РРРР-ММ-ДД гг:хх:сс", UTC), на який застосунок засвідчує існування підписів, що перевіряються далі
     * методами verifyEtsi..., з усіма їхніми об'єктами: доказ існування, наданий як вхідні дані
     * (ETSI EN 319 102-1, 5.6.3); null - немає
     */
    public void setEtsiProofOfExistenceTime(String proofOfExistenceTime) {
        this.etsiProofOfExistenceTime = proofOfExistenceTime;
    }

    private volatile boolean etsiReturnContent;

    /**
     * Методи verifyEtsi... повертають дані підпису в результаті
     */
    public void setEtsiReturnContent(boolean value) {
        this.etsiReturnContent = value;
    }

    //  The error of the method is what stops the whole validation; what is found for a signature is in its report
    private EtsiValidationResult verifyEtsi(Object signed, Object policy, Integer signerInfoIndex) {
        EtsiOptions options = new EtsiOptions("FULL-ETSI", signerInfoIndex, policy, etsiProofOfExistenceTime);
        return call(requestObject("VERIFY", new EtsiVerifyParams(signed, options, etsiReturnContent)), EtsiValidationResult.class);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Two passes: the signature value is made apart from the library
    // ---------------------------------------------------------------------------------------------------------------

    private <T> T twoPassStep1(String method, Object step1, Class<T> resultType) {
        TwoPassStep1<T> ret = call(requestObject(method, new TwoPassStep1<>(step1)),
                TypeToken.getParameterized(TwoPassStep1.class, resultType).getType());
        if (ret.step1() == null)
            throw UapkiException.unexpectedResponse(null);
        return ret.step1();
    }

    private <T> T twoPassStep2(String method, Object step2, Class<T> resultType) {
        TwoPassStep2<T> ret = call(requestObject(method, new TwoPassStep2<>(step2)),
                TypeToken.getParameterized(TwoPassStep2.class, resultType).getType());
        if (ret.step2() == null)
            throw UapkiException.unexpectedResponse(null);
        return ret.step2();
    }

    private static byte[] requireBytes(BytesOnly ret) {
        if (ret.bytes() == null)
            throw UapkiException.unexpectedResponse(null);
        return ret.bytes();
    }

    /**
     * Перший прохід двопрохідного підпису PKCS#7 (BUILD_CMS_2PASS, step1): підписані атрибути і їхній геш
     */
    public TwoPassTbs buildCmsStep1(CmsStep1Params parameters) {
        checkInit();
        return twoPassStep1("BUILD_CMS_2PASS", parameters, TwoPassTbs.class);
    }

    /**
     * Другий прохід двопрохідного підпису PKCS#7 (BUILD_CMS_2PASS, step2): готовий підпис і зауваження до нього
     */
    public SignedDocument buildCmsStep2(CmsStep2Params parameters) {
        checkInit();
        SignedDocument ret = twoPassStep2("BUILD_CMS_2PASS", parameters, SignedDocument.class);
        //  Відповідь без підпису - не результат
        if (ret.bytes().length == 0)
            throw UapkiException.unexpectedResponse(null);
        return ret;
    }

    /**
     * Перший прохід двопрохідного запиту на сертифікат (BUILD_CSR_2PASS, step1): CertificationRequestInfo і його геш
     */
    public TwoPassTbs buildCsrStep1(CsrStep1Params parameters) {
        return twoPassStep1("BUILD_CSR_2PASS", parameters, TwoPassTbs.class);
    }

    /**
     * Другий прохід двопрохідного запиту на сертифікат (BUILD_CSR_2PASS, step2): готовий запит
     */
    public byte[] buildCsrStep2(byte[] certificationRequestInfo, SignAlgo signAlgo, byte[] signature) {
        return buildCsrStep2(certificationRequestInfo, signAlgo, signature, null);
    }

    /**
     * @param signAlgoParams параметри алгоритму підпису (DER) або null
     * @see #buildCsrStep2(byte[], SignAlgo, byte[])
     */
    public byte[] buildCsrStep2(byte[] certificationRequestInfo, SignAlgo signAlgo, byte[] signature, byte[] signAlgoParams) {
        return requireBytes(twoPassStep2("BUILD_CSR_2PASS",
                new CsrStep2(certificationRequestInfo, signAlgo.oid(), signAlgoParams, signature), BytesOnly.class));
    }

    /**
     * Перший прохід XAdES-підпису (BUILD_XADES_2PASS, step1): що підписує ключ. Формат підпису і параметри статусу
     * сертифіката з parameters - для другого проходу
     *
     * @param certId     сертифікат підписувача в кеші сертифікатів
     * @param data       дані
     * @param parameters параметри підпису
     */
    public XadesStep1 buildXadesStep1(String certId, List<XadesData> data, XadesSignParams parameters) {
        XadesSignParams.SignParams p = parameters.signParams;
        return twoPassStep1("BUILD_XADES_2PASS", new XadesStep1Request(certId, p.signAlgo, p.digestAlgo, p.packaging,
                p.envelopedSignatureTransform, p.includeContentTS, p.signaturePolicy, parameters.signingTime, data), XadesStep1.class);
    }

    /**
     * Другий прохід XAdES-підпису (BUILD_XADES_2PASS, step2): значення підпису (ECDSA - DER) перевіряється і вставляється,
     * далі додаються позначки часу і дані для перевірки, яких вимагає формат
     *
     * @param step1      результат першого проходу
     * @param signature  значення підпису
     * @param data       дані, як у першому проході
     * @param parameters параметри підпису, як у першому проході
     */
    public XadesSignature buildXadesStep2(XadesStep1 step1, byte[] signature, List<XadesData> data, XadesSignParams parameters) {
        boolean detached = XadesPackaging.DETACHED.name().equals(parameters.signParams.packaging);
        return twoPassStep2("BUILD_XADES_2PASS", new XadesStep2Request(parameters.signParams.signatureFormat, step1.bytes(),
                step1.signatureId(), signature, detached ? data : null, parameters.options), XadesSignature.class);
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  XAdES
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * XAdES-підпис вибраним ключем (метод SIGN): один підпис усіх даних. ENVELOPED - один XML-документ
     *
     * @param data       дані
     * @param parameters параметри підпису
     */
    public XadesSignature signXades(List<XadesData> data, XadesSignParams parameters) {
        XadesSignRequest request = new XadesSignRequest(parameters.signParams, parameters.options, List.of(new XadesTbs("0", data)));
        XadesSignatures ret = call(requestObject("SIGN", request), XadesSignatures.class);
        if (ret.signatures() == null || ret.signatures().isEmpty())
            throw UapkiException.unexpectedResponse(null);
        return ret.signatures().get(0).withSigner(ret.digestAlgo(), ret.signerCertId());
    }

    /**
     * Перевіряє XAdES-підписи документа (метод VERIFY). Документ без даних, що зберігаються окремо, перевіряє і
     * {@link #verify(byte[], byte[])}
     *
     * @param document документ з підписом або підпис
     * @param data     дані, що зберігаються окремо від підпису (кожні зі своїм URI, якщо їх декілька), інакше null
     * @param options  параметри або null
     */
    public ValidationResult verifyXades(byte[] document, List<XadesData> data, ValidationOptions options) {
        return verifyXades(document, data, options, null);
    }

    /**
     * @param returnContent повернути підписані дані в результаті; null - за замовчуванням бібліотеки
     * @see #verifyXades(byte[], List, ValidationOptions)
     */
    public ValidationResult verifyXades(byte[] document, List<XadesData> data, ValidationOptions options, Boolean returnContent) {
        return verifyRequest(new XadesVerifyParams(new XadesDocument(document, data), options, returnContent));
    }

    /**
     * Перевіряє XAdES-підписи документа з типом валідації "FULL-ETSI" і передвстановленою політикою (null - за
     * замовчуванням). Документ без даних, що зберігаються окремо, перевіряє і {@link #verifyEtsi(byte[], byte[], String)}
     *
     * @param data            дані, що зберігаються окремо від підпису (див. verifyXades), інакше null
     * @param signerInfoIndex індекс підпису (перший - 0) або null (усі підписи)
     */
    public EtsiValidationResult verifyXadesEtsi(byte[] document, List<XadesData> data, String policyName, Integer signerInfoIndex) {
        return verifyEtsi(new XadesDocument(document, data), policyName, signerInfoIndex);
    }

    /**
     * Перевіряє XAdES-підписи документа з типом валідації "FULL-ETSI" і політикою, заданою значеннями
     *
     * @see #verifyXadesEtsi(byte[], List, String, Integer)
     */
    public EtsiValidationResult verifyXadesEtsi(byte[] document, List<XadesData> data, ValidationPolicy policy, Integer signerInfoIndex) {
        return verifyEtsi(new XadesDocument(document, data), policy, signerInfoIndex);
    }

    /**
     * Розширює XAdES-підпис до XADES_B_T, XADES_B_LT або XADES_B_LTA (метод AUGMENT_XADES). Якщо перевірка не дала
     * TOTAL-VALID, результат не має bytes, errorCode - NOT_ALLOWED, а signatureInfos пояснюють чому
     *
     * @param document        документ з підписом або підпис
     * @param data            дані, що зберігаються окремо від підпису, інакше null
     * @param format          XADES_B_T, XADES_B_LT або XADES_B_LTA
     * @param options         параметри або null
     * @param signerInfoIndex індекс підпису або null (усі підписи)
     */
    public AugmentResult augmentXades(byte[] document, List<XadesData> data, SignatureFormat format, AugmentOptions options,
                                      Integer signerInfoIndex) {
        XadesDocument signature = new XadesDocument(document, data);
        return augmentResult(requestObject("AUGMENT_XADES",
                new XadesAugmentParams(signature, XadesSignParams.xadesFormat(format), signerInfoIndex, options)));
    }

    // ---------------------------------------------------------------------------------------------------------------
    //  Utilities
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Перетворює час UTC у форматі бібліотеки ("yyyy-MM-dd HH:mm:ss" або "yyyy-MM-dd HH:mm")
     *
     * @throws DateTimeParseException якщо формат неправильний
     */
    public static Instant convertUtcTimeToInstant(String time) {
        try {
            return LocalDateTime.parse(time, DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return LocalDateTime.parse(time, DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")).toInstant(ZoneOffset.UTC);
        }
    }
}
