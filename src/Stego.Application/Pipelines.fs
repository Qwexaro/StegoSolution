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

namespace Stego.Application

open System
open System.Buffers.Binary
open Stego.Domain

module Pipelines =
    let private CryptoOverheadBytes = 28L

    let private resolveCodec (codecs: ICarrierCodec list) (ext: string) : Result<ICarrierCodec, StegoError> =
        match codecs |> List.tryFind (fun (c: ICarrierCodec) -> c.CanHandle ext) with
        | Some (codec: ICarrierCodec) -> Ok codec
        | None -> Error(UnsupportedCarrierFormat ext)

    let encodePipeline
        (codecs: ICarrierCodec list)
        (crypto: ICryptoService)
        (carrierBytes: byte[])
        (ext: string)
        (payloadBytes: byte[])
        (password: string option)
        (algorithm: CryptoAlgorithm)
        (seed: int option)
        : Result<byte[], StegoError> =

        result {
            let! codec: ICarrierCodec = resolveCodec codecs ext
            
            let! samples: CarrierSamples = codec.Decode carrierBytes
            
            let capacityBytes: int64 = Metrics.calculateCapacityBytes samples.ModifiableBytes.Length

            let! packet: byte array =
                match password with
                | Some (pwd: string) when not (String.IsNullOrWhiteSpace pwd) ->
                    let estimatedTotal: int64 =
                        int64 Protocol.HeaderSize
                        + int64 payloadBytes.Length
                        + CryptoOverheadBytes
                        + int64 Protocol.AuthTagSize

                    if estimatedTotal > capacityBytes then
                        Error(CarrierTooSmall(capacityBytes, estimatedTotal))
                    else
                        let flag: PacketFlags =
                            match algorithm with
                            | AesGcm -> PacketFlags.EncryptedAesGcm
                            | Kuznyechik -> PacketFlags.EncryptedKuznyechik

                        let encryptedLen: uint32 = uint32 (int64 payloadBytes.Length + CryptoOverheadBytes)
                        
                        let header: byte array = Protocol.serializeHeader flag encryptedLen

                        crypto.Encrypt algorithm payloadBytes pwd header
                        |> Result.map (fun (cipherBundle: byte array, authTag: byte array) ->
                            Protocol.packEncrypted header cipherBundle authTag)
                | _ ->
                    let totalRequired: int64 =
                        int64 Protocol.HeaderSize + int64 payloadBytes.Length + int64 Protocol.CrcSize

                    if totalRequired > capacityBytes then
                        Error(CarrierTooSmall(capacityBytes, totalRequired))
                    else
                        Ok(Protocol.packPlaintext payloadBytes)

            let! modifiedSamples: byte array = LsbEngine.embedBits samples.ModifiableBytes packet seed
            
            return! samples.RebuildCarrier modifiedSamples
        }

    let decodePipeline
        (codecs: ICarrierCodec list)
        (crypto: ICryptoService)
        (carrierBytes: byte[])
        (ext: string)
        (password: string option)
        (seed: int option)
        : Result<byte[], StegoError> =

        result {
            
            let! codec: ICarrierCodec = resolveCodec codecs ext
            
            let! samples: CarrierSamples = codec.Decode carrierBytes
            
            let capacityBytes: int64 = Metrics.calculateCapacityBytes samples.ModifiableBytes.Length
            
            let addressMap: int array = LsbEngine.getAddressMap samples.ModifiableBytes.Length seed

            let! headerBytes: byte array =
                LsbEngine.extractBytes samples.ModifiableBytes addressMap 0 Protocol.HeaderSize

            let! header: PacketHeader = Protocol.parseHeader headerBytes capacityBytes

            let payloadLen: int = int header.PayloadLength

            let detectedAlgo: CryptoAlgorithm option =
                if header.Flags.HasFlag PacketFlags.EncryptedKuznyechik then
                    Some Kuznyechik
                elif header.Flags.HasFlag PacketFlags.EncryptedAesGcm then
                    Some AesGcm
                else
                    None

            match detectedAlgo with
            | Some (algo: CryptoAlgorithm) ->
                match password with
                | Some (pwd: string) when not (String.IsNullOrWhiteSpace pwd) ->
                    let! cipherBundle: byte array =
                        LsbEngine.extractBytes samples.ModifiableBytes addressMap Protocol.HeaderSize payloadLen

                    let! authTag: byte array =
                        LsbEngine.extractBytes
                            samples.ModifiableBytes
                            addressMap
                            (Protocol.HeaderSize + payloadLen)
                            Protocol.AuthTagSize

                    return! crypto.Decrypt algo cipherBundle pwd headerBytes authTag
                | _ -> return! Error AuthenticationFailed

            | None ->
                let! payload: byte array =
                    LsbEngine.extractBytes samples.ModifiableBytes addressMap Protocol.HeaderSize payloadLen

                let! crcBytes: byte array =
                    LsbEngine.extractBytes
                        samples.ModifiableBytes
                        addressMap
                        (Protocol.HeaderSize + payloadLen)
                        Protocol.CrcSize

                let expectedCrc: uint32 = BinaryPrimitives.ReadUInt32LittleEndian(crcBytes.AsSpan())
                
                let actualCrc: uint32 = Protocol.computeCrc32 payload

                if expectedCrc <> actualCrc then
                    return! Error(CorruptedPayload "Несовпадение контрольной суммы CRC32: данные повреждены.")
                else
                    return payload
        }

    let inspectCarrier (codecs: ICarrierCodec list) (carrierBytes: byte[]) (ext: string) =
        result {

            let! codec: ICarrierCodec = resolveCodec codecs ext
            
            let! samples: CarrierSamples = codec.Decode carrierBytes
            
            let capacity: int64 = Metrics.calculateCapacityBytes samples.ModifiableBytes.Length
            
            let lsbStream: byte array = samples.ModifiableBytes |> Array.map (fun (b: byte) -> b &&& 1uy)
            
            let entropy: float = Metrics.calculateShannonEntropy lsbStream
            
            return samples.Kind, capacity, entropy
        
        }
