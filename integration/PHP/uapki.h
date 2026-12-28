#define FFI_SCOPE "UAPKI"
#define FFI_LIB "libuapki.so"

char* process(const char* request);
void json_free(char* answer);
void* uapki_session_create(void);
void uapki_session_free(void* session);
char* uapki_session_process(void* session, void* memory, const char* request);
void* uapki_session_shared_memory_create(void);
void uapki_session_shared_memory_free(void* memory);
char* uapki_session_shared_memory_process(void* memory, const char* request);
