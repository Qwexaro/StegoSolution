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

module LsbEngine =

    let getAddressMap (totalSamples: int) (seed: int option) : int[] =
        let indices: int array = Array.init totalSamples id

        match seed with
        | None -> indices
        | Some (s: int) ->
            let rng = Random s

            for i = totalSamples - 1 downto 1 do
                let j: int = rng.Next(i + 1)
                let tmp: int = indices.[i]
                indices.[i] <- indices.[j]
                indices.[j] <- tmp

            indices

    let embedBits (carrierSamples: byte[]) (packetBytes: byte[]) (seed: int option) : Result<byte[], StegoError> =
        let requiredSamples: int64 = int64 packetBytes.Length * 8L
        
        let availableSamples: int64 = int64 carrierSamples.Length

        if requiredSamples > availableSamples then
            Error(CarrierTooSmall(availableSamples / 8L, int64 packetBytes.Length))
        else
            let output: byte array = Array.copy carrierSamples

            let addressMap: int array = getAddressMap carrierSamples.Length seed
            
            let mutable sampleCursor: int = 0

            for byteVal: byte in packetBytes do
                for bitPos = 7 downto 0 do
                    let bit: byte = byteVal >>> bitPos &&& 1uy
                    
                    let targetIdx: int = addressMap.[sampleCursor]
                    
                    output.[targetIdx] <- (output.[targetIdx] &&& 0xFEuy) ||| bit
                    
                    sampleCursor <- sampleCursor + 1

            Ok output

    let extractBytes
        (carrierSamples: byte[])
        (addressMap: int[])
        (startByteOffset: int)
        (byteCount: int)
        : Result<byte[], StegoError> =
        
        let startBit: int = startByteOffset * 8
        
        let totalBits: int = byteCount * 8

        if startBit + totalBits > carrierSamples.Length then
            Error(CarrierTooSmall(int64 (carrierSamples.Length / 8), int64 (startByteOffset + byteCount)))
        else
            let result: byte array = Array.zeroCreate<byte> byteCount
            
            let mutable bitCursor: int = startBit

            for i = 0 to byteCount - 1 do
                let mutable acc: byte = 0uy

                for _ = 0 to 7 do
                    let targetIdx: int = addressMap.[bitCursor]
                    
                    let bit: byte = carrierSamples.[targetIdx] &&& 0x01uy
                    
                    acc <- acc <<< 1 ||| bit
                    
                    bitCursor <- bitCursor + 1

                result.[i] <- acc

            Ok result
