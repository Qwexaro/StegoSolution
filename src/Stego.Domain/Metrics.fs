/// MIT License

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
/// SOFTWARE.

namespace Stego.Domain

open System

module Metrics =
    /// <summary>Расчёт предельной вместимости в байтах при 1 LSB на отсчёт</summary>
    /// <param name="modifiableSampleCount"></param>
    /// <returns>int64</returns>
    let calculateCapacityBytes (modifiableSampleCount: int) : int64 = int64 modifiableSampleCount / 8L

    /// <summary>Расчёт MSE и PSNR (в дБ) для растровых изображений (RGB)</summary>
    /// <param name="originalRgb"></param>
    /// <param name="stegoRgb"></param>
    /// <returns></returns>
    let calculatePsnr (originalRgb: byte[]) (stegoRgb: byte[]) : float * float =
        if originalRgb.Length <> stegoRgb.Length || originalRgb.Length = 0 then
            invalidArg "stegoRgb" "Размеры оригинального и модифицированного буферов должны совпадать."

        let mutable sumSqError: float = 0.0

        for i = 0 to originalRgb.Length - 1 do
            let diff: float = float originalRgb.[i] - float stegoRgb.[i]
            
            sumSqError <- sumSqError + diff * diff

        let mse: float = sumSqError / float originalRgb.Length

        if mse = 0.0 then
            0.0, infinity
        else
            let psnr: float = 10.0 * Math.Log10(255.0 * 255.0 / mse)
            mse, psnr

    /// <summary>Расчёт SNR (отношение сигнал/шум в дБ) для PCM аудиоотсчётов</summary>
    /// <param name="originalSamples"></param>
    /// <param name="stegoSamples"></param>
    /// <returns></returns>
    let calculateSnr (originalSamples: int16[]) (stegoSamples: int16[]) : float =
        if originalSamples.Length <> stegoSamples.Length || originalSamples.Length = 0 then
            invalidArg "stegoSamples" "Размеры аудиопотоков должны совпадать."

        let mutable signalPower: float = 0.0
        
        let mutable noisePower: float = 0.0

        for i = 0 to originalSamples.Length - 1 do
            let s: float = float originalSamples.[i]
            
            let sPrime: float = float stegoSamples.[i]
            
            let diff: float = s - sPrime
            
            signalPower <- signalPower + s * s
            
            noisePower <- noisePower + diff * diff

        if noisePower = 0.0 then
            infinity
        else
            10.0 * Math.Log10(signalPower / noisePower)

    /// <summary>Расчёт энтропии Шеннона H(X) для оценки случайности младших бит</summary>
    /// <param name="bytes"></param>
    /// <returns></returns>
    let calculateShannonEntropy (bytes: byte[]) : float =
        if bytes.Length = 0 then
            0.0
        else
            let counts: int array = Array.zeroCreate<int> 256

            for b: byte in bytes do
                counts.[int b] <- counts.[int b] + 1

            let total: float = float bytes.Length

            let mutable entropy: float = 0.0

            for c: int in counts do
                if c > 0 then
                    let p: float = float c / total
                    
                    entropy <- entropy - p * Math.Log2 p

            entropy
