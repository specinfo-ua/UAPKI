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

#ifndef UAPKI_NS_CIPHER_HELPER_H
#define UAPKI_NS_CIPHER_HELPER_H


#include "uapki-ns.h"
#include "oids.h"
#include "uapkic.h"
#include "uapkif.h"
#include <functional>
#include <vector>


namespace UapkiNS {

    namespace Cipher {

        enum class Direction {
            ENCRYPT = 0,
            DECRYPT = 1
        };  //  end enum Direction

        //  AES-CBC with the padding of RFC 5652, 6.3; the parameters are the IV (RFC 3565, 4.1)
        class Aes {
        public:
            static const size_t SIZE_IV = 16;

            //  The key length of the algorithm, bytes; 0 if the algorithm is not supported
            static size_t keySize (const std::string& algo);
            static int decodeParams (const ByteArray* baEncoded, ByteArray** baIV);
            static int encodeParams (const ByteArray* baIV, ByteArray** baEncoded);
            static int generateKey (const size_t keyLen, ByteArray** baKey);
            static int generateIV (ByteArray** baIV);

        };  //  end class Aes

        class Dstu7624 {
        public:
            static const size_t SIZE_IV = 32;

            static int decodeParams (const ByteArray* baEncoded, ByteArray** baIV);
            static int encodeParams (const ByteArray* baIV, ByteArray** baEncoded);
            static int generateKey (const size_t keyLen, ByteArray** baKey);
            static int generateIV (ByteArray** baIV);

        };  //  end class Dstu7624

        class Gost28147 {
        public:
            static const size_t SIZE_IV = 8;

            static int decodeParams (const ByteArray* baEncoded, ByteArray** baIV, ByteArray** baDKE, const bool compressed = true);
            static int encodeParams (const ByteArray* baIV, const ByteArray* baDKE, ByteArray** baEncoded);
            static int generateKey (ByteArray** baKey);
            static int generateIV (ByteArray** baIV);
            static int getDKE (const Gost28147SboxId sboxId, ByteArray** baCompressedDKE);

        };  //  end class Gost28147

        //  Encryption or decryption of the content of an envelope: DSTU 7624 CFB, GOST 28147 CFB or AES-CBC with
        //  the padding. The content is not held as a whole: it is given to update() in pieces of any length, the
        //  result goes to the function in portions, the last one from final()
        class Content {
        public:
            typedef std::function<int(const uint8_t*, const size_t)> Writer;

        private:
            const Direction m_Direction;
            const Writer    m_Writer;
            AesCtx*         m_Aes;
            Dstu7624Ctx*    m_Dstu7624;
            Gost28147Ctx*   m_Gost28147;
            std::vector<uint8_t>
                            m_Portion;      //  What is not processed yet

        public:
            Content (const Direction direction, const Writer& writer);
            ~Content (void);
            Content (const Content&) = delete;
            Content& operator= (const Content&) = delete;

            int init (const UapkiNS::AlgorithmIdentifier& algoId, const ByteArray* baKey);
            int update (const uint8_t* data, const size_t len);
            int final (void);

            //  The length of the encrypted content for the content of len bytes
            static size_t encryptedSize (const std::string& algo, const size_t len);

        private:
            int processPortion (ByteArray** baOut);

        };  //  end class Content

    }   //  end namespace Cipher

}   //  end namespace UapkiNS

#endif
