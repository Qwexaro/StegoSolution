namespace Stego.Application

[<AutoOpen>]
module ResultComputationExpression =
    type ResultBuilder() =
        member _.Bind(x: Result<'e,'f>, f) = Result.bind f x
        
        member _.Return (x: 'b) = Ok x
        
        member _.ReturnFrom (x: 'b) = x
        
        member _.Zero() = Ok()

    let result: ResultBuilder = ResultBuilder()
