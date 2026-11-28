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
open System.Buffers.Binary

module Kuznyechik =

    let private pi: byte[] =
        [|
            0xFCuy
            0xEEuy
            0xDDuy
            0x11uy
            0xCFuy
            0x6Euy
            0x31uy
            0x16uy
            0xFBuy
            0xC4uy
            0xFAuy
            0xDAuy
            0x23uy
            0xC5uy
            0x04uy
            0x4Duy
            0xE9uy
            0x77uy
            0xF0uy
            0xDBuy
            0x93uy
            0x2Euy
            0x99uy
            0xBAuy
            0x17uy
            0x36uy
            0xF1uy
            0xBBuy
            0x14uy
            0xCDuy
            0x5Fuy
            0xC1uy
            0xF9uy
            0x18uy
            0x65uy
            0x5Auy
            0xE2uy
            0x5Cuy
            0xEFuy
            0x21uy
            0x81uy
            0x1Cuy
            0x3Cuy
            0x42uy
            0x8Buy
            0x01uy
            0x8Euy
            0x4Fuy
            0x05uy
            0x84uy
            0x02uy
            0xAEuy
            0xE3uy
            0x6Auy
            0x8Fuy
            0xA0uy
            0x06uy
            0x0Buy
            0xEDuy
            0x98uy
            0x7Fuy
            0xD4uy
            0xD3uy
            0x1Fuy
            0xEBuy
            0x34uy
            0x2Cuy
            0x51uy
            0xEAuy
            0xC8uy
            0x48uy
            0xABuy
            0xF2uy
            0x2Auy
            0x68uy
            0xA2uy
            0xFDuy
            0x3Auy
            0xCEuy
            0xCCuy
            0xB5uy
            0x70uy
            0x0Euy
            0x56uy
            0x08uy
            0x0Cuy
            0x76uy
            0x12uy
            0xBFuy
            0x72uy
            0x13uy
            0x47uy
            0x9Cuy
            0xB7uy
            0x5Duy
            0x87uy
            0x15uy
            0xA1uy
            0x96uy
            0x29uy
            0x10uy
            0x7Buy
            0x9Auy
            0xC7uy
            0xF3uy
            0x91uy
            0x78uy
            0x6Fuy
            0x9Duy
            0x9Euy
            0xB2uy
            0xB1uy
            0x32uy
            0x75uy
            0x19uy
            0x3Duy
            0xFFuy
            0x35uy
            0x8Auy
            0x7Euy
            0x6Duy
            0x54uy
            0xC6uy
            0x80uy
            0xC3uy
            0xBDuy
            0x0Duy
            0x57uy
            0xDFuy
            0xF5uy
            0x24uy
            0xA9uy
            0x3Euy
            0xA8uy
            0x43uy
            0xC9uy
            0xD7uy
            0x79uy
            0xD6uy
            0xF6uy
            0x7Cuy
            0x22uy
            0xB9uy
            0x03uy
            0xE0uy
            0x0Fuy
            0xECuy
            0xDEuy
            0x7Auy
            0x94uy
            0xB0uy
            0xBCuy
            0xDCuy
            0xE8uy
            0x28uy
            0x50uy
            0x4Euy
            0x33uy
            0x0Auy
            0x4Auy
            0xA7uy
            0x97uy
            0x60uy
            0x73uy
            0x1Euy
            0x00uy
            0x62uy
            0x44uy
            0x1Auy
            0xB8uy
            0x38uy
            0x82uy
            0x64uy
            0x9Fuy
            0x26uy
            0x41uy
            0xADuy
            0x45uy
            0x46uy
            0x92uy
            0x27uy
            0x5Euy
            0x55uy
            0x2Fuy
            0x8Cuy
            0xA3uy
            0xA5uy
            0x7Duy
            0x69uy
            0xD5uy
            0x95uy
            0x3Buy
            0x07uy
            0x58uy
            0xB3uy
            0x40uy
            0x86uy
            0xACuy
            0x1Duy
            0xF7uy
            0x30uy
            0x37uy
            0x6Buy
            0xE4uy
            0x88uy
            0xD9uy
            0xE7uy
            0x89uy
            0xE1uy
            0x1Buy
            0x83uy
            0x49uy
            0x4Cuy
            0x3Fuy
            0xF8uy
            0xFEuy
            0x8Duy
            0x53uy
            0xAAuy
            0x90uy
            0xCAuy
            0xD8uy
            0x85uy
            0x61uy
            0x20uy
            0x71uy
            0x67uy
            0xA4uy
            0x2Duy
            0x2Buy
            0x09uy
            0x5Buy
            0xCBuy
            0x9Buy
            0x25uy
            0xD0uy
            0xBEuy
            0xE5uy
            0x6Cuy
            0x52uy
            0x59uy
            0xA6uy
            0x74uy
            0xD2uy
            0xE6uy
            0xF4uy
            0xB4uy
            0xC0uy
            0xD1uy
            0x66uy
            0xAFuy
            0xC2uy
            0x39uy
            0x4Buy
            0x63uy
            0xB6uy
        |]

    let private lVec: byte[] =
        [|
            148uy
            32uy
            133uy
            16uy
            194uy
            192uy
            1uy
            251uy
            1uy
            192uy
            194uy
            16uy
            133uy
            32uy
            148uy
            1uy
        |]

    let private gfMul (a: byte) (b: byte) : byte =
        
        let mutable x: byte = a
        
        let mutable y: byte = b
        
        let mutable p: byte = 0uy

        for _ = 0 to 7 do
            if y &&& 1uy <> 0uy then
                p <- p ^^^ x

            let hiBit: byte = x &&& 0x80uy
            x <- x <<< 1

            if hiBit <> 0uy then
                x <- x ^^^ 0xC3uy

            y <- y >>> 1

        p

    let private rTransform (state: byte[]) : byte[] =
        let mutable acc: byte = 0uy

        for i = 0 to 15 do
            acc <- acc ^^^ gfMul (Array.get state i) (Array.get lVec i)

        let next: byte array = Array.zeroCreate<byte> 16

        Array.set next 0 acc
        
        Array.blit state 0 next 1 15
        
        next

    let private lTransform (block: byte[]) : byte[] =
        let mutable curr: byte array = Array.copy block

        for _ = 1 to 16 do
            curr <- rTransform curr

        curr

    let private sTransform (block: byte[]) : byte[] =
        Array.init 16 (fun (i: int) -> Array.get pi (int (Array.get block i)))

    let private xTransform (k: byte[]) (block: byte[]) : byte[] =
        Array.init 16 (fun (i: int) -> Array.get k i ^^^ Array.get block i)

    let private feistelRound (k: byte[]) (a1: byte[], a0: byte[]) : byte[] * byte[] =
        let t: byte array = xTransform k a1 |> sTransform |> lTransform
        
        xTransform t a0, a1

    let private roundConstants: byte[][] =
        Array.init 32 (fun (idx: int) ->
            let v: byte array = Array.zeroCreate<byte> 16
            
            Array.set v 15 (byte (idx + 1))
            
            lTransform v)

    let expandKey (masterKey: byte[]) : byte[][] =
        if masterKey.Length <> 32 then
            invalidArg "masterKey" "Длина ключа Кузнечик должна составлять 32 байта (256 бит)."

        let roundKeys: byte array array = Array.zeroCreate<byte[]> 10
        
        Array.set roundKeys 0 (Array.sub masterKey 0 16)
        
        Array.set roundKeys 1 (Array.sub masterKey 16 16)

        let mutable pair: byte array * byte array = Array.get roundKeys 0, Array.get roundKeys 1

        for i = 0 to 3 do
            for j = 0 to 7 do
                pair <- feistelRound (Array.get roundConstants (i * 8 + j)) pair

            Array.set roundKeys (2 * i + 2) (fst pair)
            
            Array.set roundKeys (2 * i + 3) (snd pair)

        roundKeys

    let encryptBlock (roundKeys: byte[][]) (block: byte[]) : byte[] =
        let mutable state: byte array = Array.copy block

        for i = 0 to 8 do
            state <- xTransform (Array.get roundKeys i) state |> sTransform |> lTransform

        xTransform (Array.get roundKeys 9) state

    let transformCtr (masterKey: byte[]) (iv12: byte[]) (input: byte[]) : byte[] =
        if iv12.Length <> 12 then
            invalidArg "iv12" "Длина IV для режима CTR должна составлять 12 байт."

        let roundKeys: byte array array = expandKey masterKey
        
        let output: byte array = Array.zeroCreate<byte> input.Length
        
        let counterBlock: byte array = Array.zeroCreate<byte> 16
        
        Array.blit iv12 0 counterBlock 0 12

        let totalBlocks: int = (input.Length + 15) / 16

        for blockIdx = 0 to totalBlocks - 1 do
            BinaryPrimitives.WriteUInt32BigEndian(counterBlock.AsSpan(12, 4), uint32 blockIdx)
            
            let gamma: byte array = encryptBlock roundKeys counterBlock
            
            let offset: int = blockIdx * 16
            
            let chunkLen: int = min 16 (input.Length - offset)

            for i = 0 to chunkLen - 1 do
                let b: byte = Array.get input (offset + i) ^^^ Array.get gamma i
            
                Array.set output (offset + i) b

        output
