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

module Stego.Tests

open System.IO
open System.Text
open Expecto
open StbImageWriteSharp
open Stego.Domain
open Stego.Application
open Stego.Infrastructure

let private createTestImageBytes (width: int) (height: int) (isPng: bool) : byte[] =
    let rgba: byte array = Array.zeroCreate<byte>(width * height * 4)

    for y = 0 to height - 1 do
        for x = 0 to width - 1 do
            let idx: int = (y * width + x) * 4
            
            Array.set rgba idx (byte (x * 7 % 256))
            
            Array.set rgba (idx + 1) (byte (y * 13 % 256))
            
            Array.set rgba (idx + 2) (byte ((x + y) % 256))
            
            Array.set rgba (idx + 3) 255uy

    use ms: MemoryStream = new MemoryStream()

    let writer: ImageWriter = ImageWriter()

    if isPng then
        writer.WritePng(rgba, width, height, ColorComponents.RedGreenBlueAlpha, ms)
    else
        writer.WriteBmp(rgba, width, height, ColorComponents.RedGreenBlueAlpha, ms)

    ms.ToArray()


[<Tests>]
let tests: Test =
    testList
        "Stego Core & Crypto Tests"
        [
            testCase "Kuznyechik matches official GOST R 34.12-2015 test vector"
            <| fun _ ->
                let key: byte array =
                    [|
                        0x88uy
                        0x99uy
                        0xAAuy
                        0xBBuy
                        0xCCuy
                        0xDDuy
                        0xEEuy
                        0xFFuy
                        0x00uy
                        0x11uy
                        0x22uy
                        0x33uy
                        0x44uy
                        0x55uy
                        0x66uy
                        0x77uy
                        0xFEuy
                        0xDCuy
                        0xBAuy
                        0x98uy
                        0x76uy
                        0x54uy
                        0x32uy
                        0x10uy
                        0x01uy
                        0x23uy
                        0x45uy
                        0x67uy
                        0x89uy
                        0xABuy
                        0xCDuy
                        0xEFuy
                    |]

                let plaintext: byte array =
                    [|
                        0x11uy
                        0x22uy
                        0x33uy
                        0x44uy
                        0x55uy
                        0x66uy
                        0x77uy
                        0x00uy
                        0xFFuy
                        0xEEuy
                        0xDDuy
                        0xCCuy
                        0xBBuy
                        0xAAuy
                        0x99uy
                        0x88uy
                    |]

                let expectedCiphertext: byte array =
                    [|
                        0x7Fuy
                        0x67uy
                        0x9Duy
                        0x90uy
                        0xBEuy
                        0xBCuy
                        0x24uy
                        0x30uy
                        0x5Auy
                        0x46uy
                        0x8Duy
                        0x42uy
                        0xB9uy
                        0xD4uy
                        0xEDuy
                        0xCDuy
                    |]

                let roundKeys: byte array array = Kuznyechik.expandKey key

                let actualCiphertext: byte array = Kuznyechik.encryptBlock roundKeys plaintext

                Expect.equal actualCiphertext expectedCiphertext "Шифрование блока должно совпадать с эталоном ГОСТ"

            testCase "LsbEngine roundtrip plain"
            <| fun _ ->
                let carrier: byte array = Array.init 1000 (fun (i: int) -> byte (i % 256))
                let payload: byte array = [| 1uy; 2uy; 3uy |]

                let result: Result<byte array, StegoError> =
                    result {

                        let! embedded: byte array = LsbEngine.embedBits carrier payload None

                        return! LsbEngine.extractBytes embedded (LsbEngine.getAddressMap carrier.Length None) 0 3

                    }

                Expect.equal result (Ok payload) "LsbEngine должен корректно извлекать данные"

            testCase "Protocol header roundtrip for Kuznyechik"
            <| fun _ ->
                let header: byte array =
                    Protocol.serializeHeader PacketFlags.EncryptedKuznyechik 100u

                let parsed: Result<PacketHeader, StegoError> = Protocol.parseHeader header 1000L

                let h: PacketHeader =
                    Expect.wantOk parsed "Заголовок Кузнечик должен успешно разбираться"

                Expect.equal h.PayloadLength 100u "Длина должна совпадать"

                Expect.isTrue (h.Flags.HasFlag PacketFlags.EncryptedKuznyechik) "Флаг Кузнечик должен быть установлен"


            testCase "Kuznyechik crypto service roundtrip and tamper detection"
            <| fun _ ->
                let crypto: ICryptoService = CryptoAdapter.createCryptoService ()

                let plain: byte array =
                    Encoding.UTF8.GetBytes "Секретное сообщение ГОСТ Р 34.12-2015"

                let pwd: string = "StrongPassword123!"

                let aad: byte array =
                    Protocol.serializeHeader PacketFlags.EncryptedKuznyechik (uint32 (plain.Length + 28))

                match crypto.Encrypt Kuznyechik plain pwd aad with
                | Error(e: StegoError) -> failtestf "Ошибка шифрования: %A" e

                | Ok(bundle: byte array, tag: byte array) ->
                    let decrypted: Result<byte array, StegoError> =
                        crypto.Decrypt Kuznyechik bundle pwd aad tag

                    Expect.equal decrypted (Ok plain) "Расшифровка с верным паролем должна вернуть исходные данные"

                    let wrongPwd: Result<byte array,StegoError> = crypto.Decrypt Kuznyechik bundle "WrongPass" aad tag

                    Expect.equal wrongPwd (Error AuthenticationFailed) "Неверный пароль должен отклоняться"

                    let tamperedTag: byte array = Array.copy tag

                    tamperedTag.[0] <- tamperedTag.[0] ^^^ 0xFFuy

                    let badTag: Result<byte array,StegoError> = crypto.Decrypt Kuznyechik bundle pwd aad tamperedTag

                    Expect.equal badTag (Error AuthenticationFailed) "Подмена тега MAC должна отклоняться"


            testCase "Full PNG pipeline with Kuznyechik and seed"
            <| fun _ ->
                let codecs: ICarrierCodec list = [ StbImageCodec() ]

                let crypto: ICryptoService = CryptoAdapter.createCryptoService ()

                let pngBytes: byte array = createTestImageBytes 64 64 true

                let secret: byte array =
                    Encoding.UTF8.GetBytes "Интеграционный тест PNG + Кузнечик + Seed"

                let encoded: Result<byte array, StegoError> =
                    Pipelines.encodePipeline codecs crypto pngBytes ".png" secret (Some "MyKey") Kuznyechik (Some 777)

                match encoded with
                | Error(e: StegoError) -> failtestf "Ошибка встраивания в PNG: %A" e

                | Ok(stegoPng: byte array) ->
                    let decoded: Result<byte array, StegoError> =
                        Pipelines.decodePipeline codecs crypto stegoPng ".png" (Some "MyKey") (Some 777)

                    Expect.equal decoded (Ok secret) "Извлеченные данные должны совпадать с исходными"

                    let noPass: Result<byte array, StegoError> =
                        Pipelines.decodePipeline codecs crypto stegoPng ".png" None (Some 777)

                    Expect.equal noPass (Error AuthenticationFailed) "Извлечение без пароля должно возвращать ошибку"


            testCase "Full BMP pipeline with AesGcm"
            <| fun _ ->
                let codecs: ICarrierCodec list = [ StbImageCodec() ]

                let crypto: ICryptoService = CryptoAdapter.createCryptoService ()

                let bmpBytes: byte array = createTestImageBytes 64 64 false

                let secret: byte array =
                    Encoding.UTF8.GetBytes "Проверка обратной совместимости с AES-GCM в BMP"

                let encoded: Result<byte array, StegoError> =
                    Pipelines.encodePipeline codecs crypto bmpBytes ".bmp" secret (Some "AesPass") AesGcm None

                match encoded with
                | Error(e: StegoError) -> failtestf "Ошибка встраивания в BMP: %A" e
                | Ok(stegoBmp: byte array) ->
                    let decoded: Result<byte array, StegoError> =
                        Pipelines.decodePipeline codecs crypto stegoBmp ".bmp" (Some "AesPass") None

                    Expect.equal decoded (Ok secret) "AES-GCM должен продолжать работать штатно"
        ]

[<EntryPoint>]
let main (args: string array) = runTestsWithCLIArgs [] args tests
