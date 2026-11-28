/// Copyright (c) 2026 Kveks (Qwexaro)

/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:

/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.

/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

namespace Stego.Infrastructure

open System
open System.Text
open System.Security.Cryptography
open Konscious.Security.Cryptography
open Stego.Domain

module CryptoAdapter =
    let private SaltSize = 16
    let private NonceSize = 12
    let private TagSize = 16

    let private deriveKeys (password: string) (salt: byte[]) =
        use argon2: Argon2id = new Argon2id(Encoding.UTF8.GetBytes(password))

        argon2.Salt <- salt

        argon2.DegreeOfParallelism <- 4

        argon2.Iterations <- 3

        argon2.MemorySize <- 65536

        let material = argon2.GetBytes(64)

        Array.sub material 0 32, Array.sub material 32 32

    let private computeKuznyechikMac
        (macKey: byte[])
        (aad: byte[])
        (salt: byte[])
        (nonce: byte[])
        (ciphertext: byte[])
        =
        use hmac: HMACSHA256 = new HMACSHA256(macKey)

        let data: byte array = Array.concat [ aad; salt; nonce; ciphertext ]

        Array.sub (hmac.ComputeHash data) 0 TagSize

    let createCryptoService () : ICryptoService =
        { new ICryptoService with
            member _.Encrypt (algorithm: CryptoAlgorithm) (plaintext: byte array) (password: string) (aad: byte array) =
                try
                    let salt: byte array = RandomNumberGenerator.GetBytes(SaltSize)

                    let nonce: byte array = RandomNumberGenerator.GetBytes(NonceSize)

                    let (encKey: byte array), (macKey: byte array) = deriveKeys password salt

                    match algorithm with
                    | AesGcm ->
                        let ciphertext: byte array = Array.zeroCreate<byte> plaintext.Length

                        let tag: byte array = Array.zeroCreate<byte> TagSize

                        use aes: AesGcm = new AesGcm(encKey, TagSize)

                        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad)

                        let bundle: byte array = Array.concat [ salt; nonce; ciphertext ]

                        Ok(bundle, tag)

                    | Kuznyechik ->
                        let ciphertext: byte array = Kuznyechik.transformCtr encKey nonce plaintext

                        let tag: byte array = computeKuznyechikMac macKey aad salt nonce ciphertext

                        let bundle: byte array = Array.concat [ salt; nonce; ciphertext ]

                        Ok(bundle, tag)

                with ex ->
                    Error(CorruptedPayload(sprintf "Ошибка шифрования: %s" ex.Message))

            member _.Decrypt
                (algorithm: CryptoAlgorithm)
                (cipherBundle: byte array)
                (password: string)
                (aad: byte array)
                (authTag: byte array)
                =
                if cipherBundle.Length < SaltSize + NonceSize || authTag.Length <> TagSize then
                    Error AuthenticationFailed
                else
                    try
                        let salt: byte array = Array.sub cipherBundle 0 SaltSize
                        
                        let nonce: byte array = Array.sub cipherBundle SaltSize NonceSize
                        
                        let cipherLen: int = cipherBundle.Length - SaltSize - NonceSize
                        
                        let ciphertext: byte array = Array.sub cipherBundle (SaltSize + NonceSize) cipherLen
                        
                        let (encKey: byte array), (macKey: byte array) = deriveKeys password salt

                        match algorithm with
                        | AesGcm ->
                            let plaintext : byte array = Array.zeroCreate<byte> ciphertext.Length
                            
                            use aes: AesGcm = new AesGcm(encKey, TagSize)
                            
                            aes.Decrypt(nonce, ciphertext, authTag, plaintext, aad)
                            
                            Ok plaintext

                        | Kuznyechik ->
                            let expectedTag: byte array = computeKuznyechikMac macKey aad salt nonce ciphertext

                            if
                                not (CryptographicOperations.FixedTimeEquals(expectedTag.AsSpan(), authTag.AsSpan()))
                            then
                                Error AuthenticationFailed
                            else
                                let plaintext: byte array = Kuznyechik.transformCtr encKey nonce ciphertext
                                Ok plaintext
                    with
                    | :? CryptographicException -> Error AuthenticationFailed
                    | _ -> Error AuthenticationFailed
        }
