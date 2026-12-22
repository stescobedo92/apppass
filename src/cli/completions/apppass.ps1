# Completion of apppass for PowerShell. Load it in this session with
#   apppass completions powershell | Out-String | Invoke-Expression
# or in every new one by adding that line to the file that $PROFILE names.

Register-ArgumentCompleter -Native -CommandName apppass, apppass.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $before = @(
        $commandAst.CommandElements | Select-Object -Skip 1 |
            Where-Object { $_.Extent.EndOffset -lt $cursorPosition } |
            ForEach-Object {
                if ($_ -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $_.Value }
                else { $_.Extent.Text }
            }
    )
    $program = Get-Command apppass -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $program) { return }

    $encoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $candidates = @(& $program __complete ":$wordToComplete" @before 2>$null)
    } finally {
        [Console]::OutputEncoding = $encoding
    }
    # Nothing is offered for a file, and PowerShell completes it.
    if ($candidates.Count -eq 0 -or $candidates[0] -eq ':files') { return }

    # Windows PowerShell, and PowerShell 7 when told to, hand a program an argument with a
    # double quote in it as something else, whatever is typed. Such a name is not offered.
    $passing = Get-Variable PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    $broken = -not $passing -or "$passing" -eq 'Legacy'

    foreach ($candidate in $candidates) {
        if ($broken -and $candidate -match '"|\\$') { continue }
        # Quoted unless it is made of characters that mean nothing here: a name is text,
        # whatever it holds.
        $text = if ($candidate -match '^[A-Za-z0-9_.@/=+-]+$' -and $candidate[0] -ne '@') { $candidate }
        else {
            "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($candidate) + "'"
        }
        [System.Management.Automation.CompletionResult]::new($text, $candidate, 'ParameterValue', $candidate)
    }
}
