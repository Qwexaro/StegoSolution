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

open System.IO
open StbImageSharp
open StbImageWriteSharp
open Stego.Domain

type StbImageCodec() =
    interface ICarrierCodec with
        member _.CanHandle(ext: string) =
            match ext.ToLowerInvariant() with
            | ".png"
            | ".bmp" -> true
            | _ -> false

        member _.Decode(rawBytes: byte[]) =
            try
                if rawBytes.Length < 8 then
                    Error(UnsupportedCarrierFormat "Файл слишком мал для изображения.")
                else
                    let isPng: bool =
                        Array.get rawBytes 0 = 0x89uy
                        && Array.get rawBytes 1 = 0x50uy
                        && Array.get rawBytes 2 = 0x4Euy
                        && Array.get rawBytes 3 = 0x47uy

                    let isBmp: bool = Array.get rawBytes 0 = 0x42uy && Array.get rawBytes 1 = 0x4Duy

                    if not isPng && not isBmp then
                        Error(UnsupportedCarrierFormat "Поддерживаются только форматы PNG и BMP.")
                    else
                        let kind: CarrierKind = if isPng then Png else Bmp

                        let image: ImageResult =
                            ImageResult.FromMemory(rawBytes, StbImageSharp.ColorComponents.RedGreenBlueAlpha)

                        let width: int = image.Width
                        
                        let height: int = image.Height
                        
                        let pixelCount: int = width * height
                        
                        let srcData: byte array = image.Data

                        let modifiable: byte array = Array.zeroCreate<byte>(pixelCount * 3)
                        
                        let alphaChannel: byte array = Array.zeroCreate<byte> pixelCount

                        for p = 0 to pixelCount - 1 do
                            let srcIdx: int = p * 4

                            let dstIdx: int = p * 3
                            
                            Array.set modifiable dstIdx (Array.get srcData srcIdx)
                            
                            Array.set modifiable (dstIdx + 1) (Array.get srcData (srcIdx + 1))
                            
                            Array.set modifiable (dstIdx + 2) (Array.get srcData (srcIdx + 2))
                            
                            Array.set alphaChannel p (Array.get srcData (srcIdx + 3))

                        let rebuild (modifiedRgb: byte[]) : Result<byte[], StegoError> =
                            if modifiedRgb.Length <> modifiable.Length then
                                Error(CorruptedPayload "Неверный размер модифицированного буфера пикселей.")
                            else
                                try
                                    let rgbaOut: byte array = Array.zeroCreate<byte>(pixelCount * 4)

                                    for p = 0 to pixelCount - 1 do
                                        let srcIdx: int = p * 3
                                        
                                        let dstIdx: int = p * 4
                                        
                                        Array.set rgbaOut dstIdx (Array.get modifiedRgb srcIdx)
                                        
                                        Array.set rgbaOut (dstIdx + 1) (Array.get modifiedRgb (srcIdx + 1))
                                        
                                        Array.set rgbaOut (dstIdx + 2) (Array.get modifiedRgb (srcIdx + 2))
                                        
                                        Array.set rgbaOut (dstIdx + 3) (Array.get alphaChannel p)

                                    use outStream: MemoryStream = new MemoryStream()
                                    
                                    let writer: ImageWriter = ImageWriter()

                                    match kind with
                                    | Png ->
                                        writer.WritePng(
                                            rgbaOut,
                                            width,
                                            height,
                                            ColorComponents.RedGreenBlueAlpha,
                                            outStream
                                        )
                                    | Bmp ->
                                        writer.WriteBmp(
                                            rgbaOut,
                                            width,
                                            height,
                                            ColorComponents.RedGreenBlueAlpha,
                                            outStream
                                        )
                                    | _ -> ()

                                    Ok(outStream.ToArray())
                                with (ex: exn) ->
                                    Error(IoError ex.Message)

                        Ok
                            {
                                Kind = kind
                                ModifiableBytes = modifiable
                                RebuildCarrier = rebuild
                            }
            with (ex: exn) ->
                Error(UnsupportedCarrierFormat ex.Message)
