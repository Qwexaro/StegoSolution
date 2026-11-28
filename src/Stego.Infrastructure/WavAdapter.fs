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
open System.Buffers.Binary
open Stego.Domain

type WavPcmCodec() =
    interface ICarrierCodec with
        member _.CanHandle(ext: string) =
            ext.Equals(".wav", StringComparison.OrdinalIgnoreCase)

        member _.Decode(rawBytes: byte[]) =
            if rawBytes.Length < 44 then
                Error(UnsupportedCarrierFormat "Файл WAV слишком короткий.")
            elif
                Encoding.ASCII.GetString(rawBytes, 0, 4) <> "RIFF"
                || Encoding.ASCII.GetString(rawBytes, 8, 4) <> "WAVE"
            then
                Error(UnsupportedCarrierFormat "Отсутствует заголовок RIFF/WAVE.")
            else
                let mutable pos: int = 12

                let mutable audioFormat: uint16 = 0us

                let mutable bitsPerSample: uint16 = 0us

                let mutable dataOffset: int = -1

                let mutable dataSize: int = 0

                while pos + 8 <= rawBytes.Length do
                    let chunkId: string = Encoding.ASCII.GetString(rawBytes, pos, 4)

                    let chunkSize: int =
                        int (BinaryPrimitives.ReadUInt32LittleEndian(rawBytes.AsSpan(pos + 4, 4)))

                    let chunkDataStart: int = pos + 8

                    if chunkId = "fmt " && chunkSize >= 16 && chunkDataStart + 16 <= rawBytes.Length then
                        audioFormat <- BinaryPrimitives.ReadUInt16LittleEndian(rawBytes.AsSpan(chunkDataStart, 2))

                        bitsPerSample <-
                            BinaryPrimitives.ReadUInt16LittleEndian(rawBytes.AsSpan(chunkDataStart + 14, 2))

                    elif chunkId = "data" then
                        dataOffset <- chunkDataStart

                        dataSize <- min chunkSize (rawBytes.Length - chunkDataStart)

                    let paddedSize: int = if chunkSize % 2 = 1 then chunkSize + 1 else chunkSize

                    pos <- chunkDataStart + paddedSize

                if dataOffset < 0 || audioFormat <> 1us && audioFormat <> 3us then
                    Error(UnsupportedCarrierFormat "Поддерживается только несжатый PCM WAV (0x0001).")
                elif bitsPerSample <> 16us && bitsPerSample <> 24us && bitsPerSample <> 32us then
                    Error(UnsupportedCarrierFormat(sprintf "Неподдерживаемая разрядность WAV: %d бит." bitsPerSample))
                else
                    let bytesPerSample: int = int bitsPerSample / 8

                    let sampleCount: int = dataSize / bytesPerSample

                    let modifiable: byte array =
                        Array.init sampleCount (fun (i: int) -> rawBytes.[dataOffset + i * bytesPerSample])

                    let rebuild (modifiedLsbBytes: byte[]) : Result<byte[], StegoError> =
                        let outWav: byte array = Array.copy rawBytes

                        for i = 0 to sampleCount - 1 do
                            outWav.[dataOffset + i * bytesPerSample] <- modifiedLsbBytes.[i]

                        Ok outWav

                    Ok
                        {
                            Kind = WavPcm
                            ModifiableBytes = modifiable
                            RebuildCarrier = rebuild
                        }
