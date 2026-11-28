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

namespace Stego.Domain

open System
open System.Buffers.Binary

module Protocol =
    let MagicBytes = [| 0x53uy; 0x54uy |]

    let MagicUint16 = 0x5354us

    let CurrentVersion = 0x01uy

    let HeaderSize = 8

    let AuthTagSize = 16

    let CrcSize = 4

    let isEncryptedFlags (flags: PacketFlags) =
        flags.HasFlag PacketFlags.EncryptedAesGcm
        || flags.HasFlag PacketFlags.EncryptedKuznyechik

    let private crc32Table: uint32 array =
        Array.init 256 (fun (i: int) ->
            let mutable crc: uint32 = uint32 i

            for _ in 0..7 do
                if crc &&& 1u <> 0u then
                    crc <- (crc >>> 1) ^^^ 0xEDB88320u
                else
                    crc <- crc >>> 1

            crc)

    let computeCrc32 (data: byte[]) : uint32 =
        let mutable crc: uint32 = 0xFFFFFFFFu

        for b: byte in data do
            let idx: int = int (crc ^^^ uint32 b &&& 0xFFu)
            crc <- (crc >>> 8) ^^^ Array.get crc32Table idx

        ~~~crc

    let serializeHeader (flags: PacketFlags) (payloadLength: uint32) : byte[] =
        let buf: byte array = Array.zeroCreate<byte> HeaderSize
        
        Array.set buf 0 (Array.get MagicBytes 0)
        
        Array.set buf 1 (Array.get MagicBytes 1)
        
        Array.set buf 2 CurrentVersion
        
        Array.set buf 3 (byte flags)
        
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), payloadLength)

        buf

    let parseHeader (headerBytes: byte[]) (maxCapacityBytes: int64) : Result<PacketHeader, StegoError> =
        if headerBytes.Length < HeaderSize then
            Error(CorruptedPayload "Заголовок пакета усечён.")
        elif
            Array.get headerBytes 0 <> Array.get MagicBytes 0
            || Array.get headerBytes 1 <> Array.get MagicBytes 1
        then
            Error(InvalidMagicSignature(Array.sub headerBytes 0 2))
        elif Array.get headerBytes 2 <> CurrentVersion then
            Error(CorruptedPayload $"Неподдерживаемая версия протокола: 0x%02X{Array.get headerBytes 2}")
        else
            let flags: PacketFlags = LanguagePrimitives.EnumOfValue(Array.get headerBytes 3)

            let payloadLen: uint32 =
                BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.AsSpan(4, 4))

            let trailerSize: int64 =
                if isEncryptedFlags flags then
                    int64 AuthTagSize
                else
                    int64 CrcSize

            let totalPacketSize: int64 = int64 HeaderSize + int64 payloadLen + trailerSize

            if totalPacketSize > maxCapacityBytes then
                Error(CarrierTooSmall(maxCapacityBytes, totalPacketSize))
            else
                Ok
                    {
                        Magic = MagicUint16
                        Version = Array.get headerBytes 2
                        Flags = flags
                        PayloadLength = payloadLen
                    }

    let packPlaintext (payload: byte[]) : byte[] =
        let header: byte array = serializeHeader PacketFlags.None (uint32 payload.Length)
        
        let crc: uint32 = computeCrc32 payload
        
        let crcBytes: byte array = Array.zeroCreate<byte> CrcSize
        
        BinaryPrimitives.WriteUInt32LittleEndian(crcBytes.AsSpan(), crc)
        
        Array.concat [ header; payload; crcBytes ]

    let packEncrypted (header: byte[]) (ciphertext: byte[]) (authTag: byte[]) : byte[] =
        Array.concat [ header; ciphertext; authTag ]
