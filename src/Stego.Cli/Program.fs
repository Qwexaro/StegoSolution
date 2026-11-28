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

open System.IO
open Argu
open Stego.Domain
open Stego.Application
open Stego.Infrastructure

type CliAlgo =
    | Aes = 1
    | Kuznyechik = 2

type EmbedArgs =
    | [<Mandatory; AltCommandLine("-i")>] Input of string
    | [<Mandatory; AltCommandLine("-o")>] Output of string
    | [<Mandatory; AltCommandLine("-m")>] Message of string
    | [<AltCommandLine("-p")>] Password of string
    | [<AltCommandLine("-a")>] Algo of CliAlgo
    | [<AltCommandLine("-s")>] Seed of int

    interface IArgParserTemplate with
        member this.Usage =
            match this with
            | Input _ -> "Путь к исходному файлу-контейнеру (PNG, BMP, WAV)."
            | Output _ -> "Путь для сохранения стегоконтейнера."
            | Message _ -> "Путь к файлу с секретным сообщением."
            | Password _ -> "Пароль для шифрования."
            | Algo _ -> "Алгоритм шифрования: kuznyechik (по умолчанию) или aes."
            | Seed _ -> "Зерно ГПСЧ для псевдослучайного распределения бит."

type ExtractArgs =
    | [<Mandatory; AltCommandLine("-i")>] Input of string
    | [<Mandatory; AltCommandLine("-o")>] Output of string
    | [<AltCommandLine("-p")>] Password of string
    | [<AltCommandLine("-s")>] Seed of int

    interface IArgParserTemplate with
        member this.Usage =
            match this with
            | Input _ -> "Путь к стегоконтейнеру."
            | Output _ -> "Путь для сохранения извлеченного сообщения."
            | Password _ -> "Пароль для расшифровки."
            | Seed _ -> "Зерно ГПСЧ."

type InspectArgs =
    | [<Mandatory; AltCommandLine("-i")>] Input of string

    interface IArgParserTemplate with
        member this.Usage =
            match this with
            | Input _ -> "Путь к файлу-контейнеру для анализа вместимости и энтропии."

type CliArgs =
    | [<CliPrefix(CliPrefix.None)>] Embed of ParseResults<EmbedArgs>
    | [<CliPrefix(CliPrefix.None)>] Extract of ParseResults<ExtractArgs>
    | [<CliPrefix(CliPrefix.None)>] Inspect of ParseResults<InspectArgs>

    interface IArgParserTemplate with
        member this.Usage =
            match this with
            | Embed _ -> "Встроить данные в контейнер."
            | Extract _ -> "Извлечь данные из контейнера."
            | Inspect _ -> "Проверить вместимость и энтропию контейнера."

[<EntryPoint>]
let main (argv: string array) =
    let parser: ArgumentParser<CliArgs> =
        ArgumentParser.Create<CliArgs>(programName = "stego-cli")

    let codecs: ICarrierCodec list = [ StbImageCodec() ]

    let crypto: ICryptoService = CryptoAdapter.createCryptoService ()

    try
        let results: ParseResults<CliArgs> =
            parser.ParseCommandLine(inputs = argv, raiseOnUsage = true)

        match results.GetSubCommand() with
        | Embed(embedArgs: ParseResults<EmbedArgs>) ->
            let inPath: string = embedArgs.GetResult EmbedArgs.Input

            let outPath: string = embedArgs.GetResult EmbedArgs.Output

            let msgPath: string = embedArgs.GetResult EmbedArgs.Message

            let pwd: string option = embedArgs.TryGetResult EmbedArgs.Password

            let seed: int option = embedArgs.TryGetResult EmbedArgs.Seed

            let algo: CryptoAlgorithm =
                match embedArgs.GetResult(Algo, defaultValue = CliAlgo.Kuznyechik) with
                | CliAlgo.Aes -> AesGcm
                | _ -> Kuznyechik

            let carrierBytes: byte array = File.ReadAllBytes inPath

            let payloadBytes: byte array = File.ReadAllBytes msgPath

            let ext: string = Path.GetExtension inPath

            match Pipelines.encodePipeline codecs crypto carrierBytes ext payloadBytes pwd algo seed with
            | Ok(stegoBytes: byte array) ->
                File.WriteAllBytes(outPath, stegoBytes)
                printfn "Данные успешно встроены (алгоритм: %A)." algo
                0
            | Error err ->
                eprintfn "Ошибка встраивания: %A" err
                1

        | Extract(extractArgs: ParseResults<ExtractArgs>) ->
            let inPath: string = extractArgs.GetResult ExtractArgs.Input
            let outPath: string = extractArgs.GetResult ExtractArgs.Output
            let pwd: string option = extractArgs.TryGetResult ExtractArgs.Password
            let seed: int option = extractArgs.TryGetResult ExtractArgs.Seed

            let carrierBytes: byte array = File.ReadAllBytes inPath
            let ext: string = Path.GetExtension inPath

            match Pipelines.decodePipeline codecs crypto carrierBytes ext pwd seed with
            | Ok(payload: byte array) ->
                File.WriteAllBytes(outPath, payload)
                printfn "Данные успешно извлечены (%d байт)." payload.Length
                0
            | Error(err: StegoError) ->
                eprintfn "Ошибка извлечения: %A" err
                1

        | Inspect(inspectArgs: ParseResults<InspectArgs>) ->
            let inPath: string = inspectArgs.GetResult Input
            let carrierBytes: byte array = File.ReadAllBytes inPath
            let ext: string = Path.GetExtension inPath

            match Pipelines.inspectCarrier codecs carrierBytes ext with
            | Ok(kind: CarrierKind, capacity: int64, entropy: float) ->
                printfn $"Формат: %A{kind} | Вместимость: %d{capacity} байт | Энтропия LSB: %.4f{entropy}"
                0
            | Error(err: StegoError) ->
                eprintfn "Ошибка анализа: %A" err
                1
    with :? ArguParseException as (ex: ArguParseException) ->
        printfn "%s" ex.Message
        1
