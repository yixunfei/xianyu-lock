Set-StrictMode -Version Latest

# Shared text, AST, workflow, and release-wrapper assertions.
function Read-TextFile {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  if (-not (Test-Path $Path -PathType Leaf)) {
    throw "Required file is missing: $Path"
  }
  return Get-Content -Path $Path -Raw
}

function Require-Text {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Text,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $content = Read-TextFile -Path $Path
  if (-not $content.Contains($Text)) {
    throw $Message
  }
}

function Forbid-Text {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Text,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $content = Read-TextFile -Path $Path
  if ($content.Contains($Text)) {
    throw $Message
  }
}

function Forbid-TextUnderPath {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Filter,
    [Parameter(Mandatory = $true)]
    [string]$Text,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  if (-not (Test-Path $Path -PathType Container)) {
    throw "Required directory is missing: $Path"
  }
  foreach ($file in Get-ChildItem -Path $Path -Recurse -File -Filter $Filter) {
    $content = Get-Content -LiteralPath $file.FullName -Raw
    if ($content.Contains($Text)) {
      throw "$Message File: $($file.FullName)"
    }
  }
}

function Forbid-RegexUnderPath {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Filter,
    [Parameter(Mandatory = $true)]
    [string]$Pattern,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  if (-not (Test-Path $Path -PathType Container)) {
    throw "Required directory is missing: $Path"
  }
  foreach ($file in Get-ChildItem -Path $Path -Recurse -File -Filter $Filter) {
    $content = Get-Content -LiteralPath $file.FullName -Raw
    if ([regex]::IsMatch($content, $Pattern)) {
      throw "$Message File: $($file.FullName)"
    }
  }
}

function Require-RegexUnderPath {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Filter,
    [Parameter(Mandatory = $true)]
    [string]$Pattern,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  if (-not (Test-Path $Path -PathType Container)) {
    throw "Required directory is missing: $Path"
  }
  foreach ($file in Get-ChildItem -Path $Path -Recurse -File -Filter $Filter) {
    $content = Get-Content -LiteralPath $file.FullName -Raw
    if ([regex]::IsMatch($content, $Pattern)) {
      return
    }
  }
  throw $Message
}

function Assert-FileSha256 {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$ExpectedSha256,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  if (-not (Test-Path $Path -PathType Leaf)) {
    throw "Required file is missing: $Path"
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToUpperInvariant()
  if ($actual -ne $ExpectedSha256.ToUpperInvariant()) {
    throw "$Message Actual SHA256: $actual"
  }
}

function Get-PowerShellAst {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  if (-not (Test-Path $Path -PathType Leaf)) {
    throw "Required file is missing: $Path"
  }
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path $Path).Path,
    [ref]$tokens,
    [ref]$errors
  )
  if ($errors.Count -gt 0) {
    throw "PowerShell parse errors in $Path`: $($errors[0].Message)"
  }
  return $ast
}

function Get-PowerShellCommandAsts {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast
  )

  return @($Ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst]
      }, $true))
}

function Require-PowerShellCommand {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Name,
    [string[]]$Arguments = @(),
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $commands = Get-PowerShellCommandAsts -Ast (Get-PowerShellAst -Path $Path)
  foreach ($command in $commands) {
    $commandName = $command.GetCommandName()
    if ($null -eq $commandName -or $commandName -ne $Name) {
      continue
    }
    $elements = @($command.CommandElements | ForEach-Object { $_.Extent.Text })
    $missing = @($Arguments | Where-Object { $elements -notcontains $_ })
    if ($missing.Count -eq 0) {
      return
    }
  }
  throw $Message
}

function Forbid-PowerShellCommand {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Name,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $commands = Get-PowerShellCommandAsts -Ast (Get-PowerShellAst -Path $Path)
  foreach ($command in $commands) {
    if ($command.GetCommandName() -eq $Name) {
      throw $Message
    }
  }
}

function Require-PowerShellAssignment {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$VariableName,
    [Parameter(Mandatory = $true)]
    [string]$ExpectedValue,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $ast = Get-PowerShellAst -Path $Path
  $assignments = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst]
      }, $true))
  foreach ($assignment in $assignments) {
    if ($assignment.Left.Extent.Text.Trim() -eq "`$$VariableName" -and
        $assignment.Right.Extent.Text.Trim() -eq $ExpectedValue) {
      return
    }
  }
  throw $Message
}

function Require-PowerShellIfConditionText {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$RequiredText,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $ast = Get-PowerShellAst -Path $Path
  $ifStatements = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst]
      }, $true))
  foreach ($ifStatement in $ifStatements) {
    foreach ($clause in $ifStatement.Clauses) {
      if ($clause.Item1.Extent.Text.Contains($RequiredText)) {
        return
      }
    }
  }
  throw $Message
}

function Get-PowerShellFunctionDefinition {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Name
  )

  $ast = Get-PowerShellAst -Path $Path
  $matches = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
          $node.Name -eq $Name
      }, $true))
  if ($matches.Count -ne 1) {
    throw "Expected exactly one PowerShell function '$Name' in $Path."
  }
  return $matches[0]
}

function Test-PowerShellAstHasFunctionAncestor {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast
  )

  $current = $Ast.Parent
  while ($null -ne $current) {
    if ($current -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
      return $true
    }
    $current = $current.Parent
  }
  return $false
}

function Get-NearestPowerShellIfAncestor {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast
  )

  $current = $Ast.Parent
  while ($null -ne $current) {
    if ($current -is [System.Management.Automation.Language.IfStatementAst]) {
      return $current
    }
    $current = $current.Parent
  }
  return $null
}

function Test-PowerShellAstWithinScope {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast,
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Scope
  )

  return $Ast.Extent.StartOffset -ge $Scope.Extent.StartOffset -and
    $Ast.Extent.EndOffset -le $Scope.Extent.EndOffset
}

function Get-TopLevelPowerShellCommands {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  $commands = Get-PowerShellCommandAsts -Ast (Get-PowerShellAst -Path $Path)
  return @($commands | Where-Object {
      -not (Test-PowerShellAstHasFunctionAncestor -Ast $_)
    })
}

function Get-PowerShellNamedArgumentAst {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.CommandAst]$Command,
    [Parameter(Mandatory = $true)]
    [string]$Name
  )

  $elements = @($Command.CommandElements)
  for ($index = 0; $index -lt $elements.Count - 1; $index += 1) {
    if ($elements[$index].Extent.Text -eq "-$Name") {
      return $elements[$index + 1]
    }
  }
  return $null
}

function Get-PowerShellStaticStringValues {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast
  )

  return @($Ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.StringConstantExpressionAst]
      }, $true) | ForEach-Object { $_.Value })
}

function Test-ExactStringSequence {
  param(
    [string[]]$Actual = @(),
    [string[]]$Expected = @()
  )

  if ($Actual.Count -ne $Expected.Count) {
    return $false
  }
  for ($index = 0; $index -lt $Expected.Count; $index += 1) {
    if ($Actual[$index] -cne $Expected[$index]) {
      return $false
    }
  }
  return $true
}

function Require-TopLevelNativeCheckedInvocation {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [Parameter(Mandatory = $true)]
    [string[]]$Arguments,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $matches = @()
  foreach ($command in (Get-TopLevelPowerShellCommands -Path $Path)) {
    if ($command.GetCommandName() -ne 'Invoke-NativeChecked') {
      continue
    }
    $executableAst = Get-PowerShellNamedArgumentAst `
      -Command $command `
      -Name 'Executable'
    $argumentsAst = Get-PowerShellNamedArgumentAst `
      -Command $command `
      -Name 'Arguments'
    if ($null -eq $executableAst -or $null -eq $argumentsAst) {
      continue
    }
    if ($executableAst -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
        $executableAst.Value -cne $Executable) {
      continue
    }
    $actualArguments = Get-PowerShellStaticStringValues -Ast $argumentsAst
    if (Test-ExactStringSequence -Actual $actualArguments -Expected $Arguments) {
      $matches += $command
    }
  }
  if ($matches.Count -ne 1) {
    throw $Message
  }
  return $matches[0]
}

function Get-PowerShellIfWithCondition {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.Ast]$Ast,
    [Parameter(Mandatory = $true)]
    [string]$NormalizedCondition,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $matches = @()
  foreach ($ifStatement in @($Ast.FindAll({
          param($node)
          $node -is [System.Management.Automation.Language.IfStatementAst]
        }, $true))) {
    if ($ifStatement.Clauses.Count -ne 1) {
      continue
    }
    $condition = $ifStatement.Clauses[0].Item1.Extent.Text -replace '\s', ''
    if ($condition -ceq $NormalizedCondition) {
      $matches += $ifStatement
    }
  }
  if ($matches.Count -ne 1) {
    throw $Message
  }
  return $matches[0]
}

function Assert-TestAllNativeFailureSemantics {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  $nativeFunction = Get-PowerShellFunctionDefinition `
    -Path $Path `
    -Name 'Invoke-NativeChecked'
  $nativeLaunches = @($nativeFunction.Body.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
          $node.InvocationOperator -eq 'Ampersand' -and
          $node.CommandElements.Count -eq 2 -and
          $node.CommandElements[0].Extent.Text -ceq '$Executable' -and
          $node.CommandElements[1].Extent.Text -ceq '@Arguments'
      }, $true))
  if ($nativeLaunches.Count -ne 1) {
    throw 'Invoke-NativeChecked must execute exactly the supplied executable and argument splat.'
  }
  $nativeFailure = Get-PowerShellIfWithCondition `
    -Ast $nativeFunction.Body `
    -NormalizedCondition '$LASTEXITCODE-ne0' `
    -Message 'Invoke-NativeChecked must branch on a non-zero native exit code.'
  $nativeThrows = @($nativeFailure.Clauses[0].Item2.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ThrowStatementAst]
      }, $true))
  if ($nativeThrows.Count -ne 1 -or
      $nativeLaunches[0].Extent.StartOffset -ge $nativeFailure.Extent.StartOffset) {
    throw 'Invoke-NativeChecked must throw after, and only after, a failed native invocation.'
  }
  $nativeReturns = @($nativeFunction.Body.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ReturnStatementAst]
      }, $true))
  if ($nativeReturns.Count -ne 0) {
    throw 'Invoke-NativeChecked must not return before checking the native exit code.'
  }

  $noMatchesFunction = Get-PowerShellFunctionDefinition `
    -Path $Path `
    -Name 'Invoke-ExpectNoMatches'
  $noMatchLaunches = @($noMatchesFunction.Body.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
          $node.InvocationOperator -eq 'Ampersand' -and
          $node.CommandElements.Count -eq 2 -and
          $node.CommandElements[0].Extent.Text -ceq '$executable' -and
          $node.CommandElements[1].Extent.Text -ceq '@arguments'
      }, $true))
  if ($noMatchLaunches.Count -ne 1) {
    throw 'Invoke-ExpectNoMatches must execute exactly the supplied search command.'
  }
  $exitOne = Get-PowerShellIfWithCondition `
    -Ast $noMatchesFunction.Body `
    -NormalizedCondition '$LASTEXITCODE-eq1' `
    -Message 'Invoke-ExpectNoMatches must recognize rg exit code 1 as no matches.'
  $exitZero = Get-PowerShellIfWithCondition `
    -Ast $noMatchesFunction.Body `
    -NormalizedCondition '$LASTEXITCODE-eq0' `
    -Message 'Invoke-ExpectNoMatches must recognize rg exit code 0 as forbidden matches.'
  $exitOneAssignments = @($exitOne.Clauses[0].Item2.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
          $node.Left.Extent.Text -ceq '$global:LASTEXITCODE' -and
          $node.Right.Extent.Text.Trim() -ceq '0'
      }, $true))
  $exitOneReturns = @($exitOne.Clauses[0].Item2.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ReturnStatementAst]
      }, $true))
  if ($exitOneAssignments.Count -ne 1 -or
      $exitOneReturns.Count -ne 1 -or
      $exitOneAssignments[0].Extent.StartOffset -ge $exitOneReturns[0].Extent.StartOffset) {
    throw 'Invoke-ExpectNoMatches must normalize exit code 1 and then return successfully.'
  }
  $allNoMatchReturns = @($noMatchesFunction.Body.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ReturnStatementAst]
      }, $true))
  if ($allNoMatchReturns.Count -ne 1 -or
      -not [object]::ReferenceEquals($allNoMatchReturns[0], $exitOneReturns[0])) {
    throw 'Invoke-ExpectNoMatches must have no success return outside the exit-code-1 branch.'
  }
  $exitZeroThrows = @($exitZero.Clauses[0].Item2.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ThrowStatementAst] -and
          $node.Extent.Text.Contains('Forbidden matches found')
      }, $true))
  if ($exitZeroThrows.Count -ne 1 -or
      $noMatchLaunches[0].Extent.StartOffset -ge $exitOne.Extent.StartOffset -or
      $exitOne.Extent.StartOffset -ge $exitZero.Extent.StartOffset) {
    throw 'Invoke-ExpectNoMatches must return on exit 1 and throw Forbidden matches on exit 0 in that order.'
  }
}

function Assert-TestAllWorkflow {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  Assert-TestAllNativeFailureSemantics -Path $Path
  foreach ($command in (Get-TopLevelPowerShellCommands -Path $Path)) {
    if (@('flutter', 'dart', 'node') -contains $command.GetCommandName()) {
      throw "test_all.ps1 must route native command '$($command.GetCommandName())' through Invoke-NativeChecked."
    }
  }

  $pubGet = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'flutter' `
    -Arguments @('pub', 'get', '--enforce-lockfile') `
    -Message 'test_all.ps1 must check flutter pub get --enforce-lockfile through Invoke-NativeChecked.'
  $format = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'dart' `
    -Arguments @('format', '--output=none', '--set-exit-if-changed', 'lib', 'test', 'scripts') `
    -Message 'test_all.ps1 must check non-mutating Dart format validation through Invoke-NativeChecked.'
  $analyze = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'flutter' `
    -Arguments @('analyze', '--no-pub') `
    -Message 'test_all.ps1 must check flutter analyze through Invoke-NativeChecked.'
  $test = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'flutter' `
    -Arguments @('test', '--no-pub') `
    -Message 'test_all.ps1 must check flutter test through Invoke-NativeChecked.'
  $coverageTest = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'flutter' `
    -Arguments @('test', '--no-pub', '--coverage') `
    -Message 'test_all.ps1 coverage mode must keep checked flutter test execution.'
  $placeholderAudit = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'node' `
    -Arguments @('scripts/audit_i18n_placeholders.js') `
    -Message 'test_all.ps1 must check the i18n placeholder audit through Invoke-NativeChecked.'
  $catalogAudit = Require-TopLevelNativeCheckedInvocation `
    -Path $Path `
    -Executable 'node' `
    -Arguments @('scripts/maintain_i18n_catalog.js', '--limit', '20') `
    -Message 'test_all.ps1 must check the i18n catalog audit through Invoke-NativeChecked.'

  foreach ($unconditionalCall in @(
      $pubGet,
      $format,
      $analyze,
      $placeholderAudit,
      $catalogAudit
    )) {
    if ($null -ne (Get-NearestPowerShellIfAncestor -Ast $unconditionalCall)) {
      throw 'Required test_all.ps1 validation calls must not be hidden inside conditional branches.'
    }
  }
  $coverageIf = Get-PowerShellIfWithCondition `
    -Ast (Get-PowerShellAst -Path $Path) `
    -NormalizedCondition '$Coverage' `
    -Message 'test_all.ps1 must retain the real coverage/non-coverage test branch.'
  $coverageInFunction = Test-PowerShellAstHasFunctionAncestor -Ast $coverageIf
  $coverageParentIf = Get-NearestPowerShellIfAncestor -Ast $coverageIf
  $coverageTestParentIf = Get-NearestPowerShellIfAncestor -Ast $coverageTest
  $normalTestParentIf = Get-NearestPowerShellIfAncestor -Ast $test
  $coverageTestParentCondition = if ($null -eq $coverageTestParentIf) {
    ''
  } else {
    $coverageTestParentIf.Clauses[0].Item1.Extent.Text -replace '\s', ''
  }
  $normalTestParentCondition = if ($null -eq $normalTestParentIf) {
    ''
  } else {
    $normalTestParentIf.Clauses[0].Item1.Extent.Text -replace '\s', ''
  }
  $coverageTestInThen = Test-PowerShellAstWithinScope `
    -Ast $coverageTest `
    -Scope $coverageIf.Clauses[0].Item2
  $normalTestInElse = Test-PowerShellAstWithinScope `
    -Ast $test `
    -Scope $coverageIf.ElseClause
  if ($coverageInFunction -or
      $null -ne $coverageParentIf -or
      $null -eq $coverageIf.ElseClause -or
      $coverageTestParentCondition -cne '$Coverage' -or
      $normalTestParentCondition -cne '$Coverage' -or
      -not $coverageTestInThen -or
      -not $normalTestInElse) {
    throw 'test_all.ps1 must run checked coverage tests in the Coverage branch and checked normal tests in its else branch.'
  }

  $testOffsets = @($test.Extent.StartOffset, $coverageTest.Extent.StartOffset)
  $firstTestOffset = ($testOffsets | Measure-Object -Minimum).Minimum
  $lastTestOffset = ($testOffsets | Measure-Object -Maximum).Maximum
  if ($pubGet.Extent.StartOffset -ge $format.Extent.StartOffset -or
      $format.Extent.StartOffset -ge $analyze.Extent.StartOffset -or
      $analyze.Extent.StartOffset -ge $firstTestOffset -or
      $lastTestOffset -ge $placeholderAudit.Extent.StartOffset -or
      $placeholderAudit.Extent.StartOffset -ge $catalogAudit.Extent.StartOffset) {
    throw 'test_all.ps1 must run pub get, non-mutating format, analyze, tests, and both i18n audits in fail-fast order.'
  }

  $noMatchCalls = @(Get-TopLevelPowerShellCommands -Path $Path | Where-Object {
      $_.GetCommandName() -eq 'Invoke-ExpectNoMatches'
    })
  if ($noMatchCalls.Count -lt 2) {
    throw 'test_all.ps1 must retain checked no-match scans for legacy helpers and catalog interpolation.'
  }
  foreach ($noMatchCall in $noMatchCalls) {
    if ($null -ne (Get-NearestPowerShellIfAncestor -Ast $noMatchCall)) {
      throw 'test_all.ps1 no-match scans must not be hidden inside conditional branches.'
    }
  }
}

function Get-TestAllCommandInBlock {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.StatementBlockAst]$Block,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $matches = @(Get-PowerShellCommandAsts -Ast $Block | Where-Object {
      $_.InvocationOperator -eq 'Ampersand' -and
        $_.Extent.Text.Contains('test_all.ps1') -and
        $_.Extent.Text.Contains('Join-Path')
    })
  if ($matches.Count -ne 1) {
    throw $Message
  }
  return $matches[0]
}

function Assert-TestAllCallFailureGuard {
  param(
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.StatementBlockAst]$Block,
    [Parameter(Mandatory = $true)]
    [System.Management.Automation.Language.CommandAst]$Call,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $guards = @($Block.FindAll({
        param($node)
        if ($node -isnot [System.Management.Automation.Language.IfStatementAst] -or
            $node.Clauses.Count -ne 1) {
          return $false
        }
        $condition = $node.Clauses[0].Item1.Extent.Text
        return $condition.Contains('$LASTEXITCODE') -and
          $condition.Contains('$?') -and
          $node.Extent.StartOffset -gt $Call.Extent.StartOffset
      }, $true))
  if ($guards.Count -ne 1) {
    throw $Message
  }
  $throws = @($guards[0].Clauses[0].Item2.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.ThrowStatementAst]
      }, $true))
  if ($throws.Count -ne 1) {
    throw $Message
  }
}

function Assert-ReleaseValidationBranches {
  param(
    [Parameter(Mandatory = $true)]
    [string]$BuildPath,
    [Parameter(Mandatory = $true)]
    [string]$PackagePath
  )

  $buildIf = Get-PowerShellIfWithCondition `
    -Ast (Get-PowerShellAst -Path $BuildPath) `
    -NormalizedCondition '-not$SkipValidation' `
    -Message 'build_release.ps1 must retain a real -not $SkipValidation AST branch.'
  $buildInFunction = Test-PowerShellAstHasFunctionAncestor -Ast $buildIf
  $buildParentIf = Get-NearestPowerShellIfAncestor -Ast $buildIf
  if ($buildInFunction -or $null -ne $buildParentIf) {
    throw 'build_release.ps1 validation branch must execute in the top-level release workflow.'
  }
  $buildBlock = $buildIf.Clauses[0].Item2
  $buildCall = Get-TestAllCommandInBlock `
    -Block $buildBlock `
    -Message 'build_release.ps1 must invoke test_all.ps1 inside the non-skip validation branch.'
  $buildCallParentIf = Get-NearestPowerShellIfAncestor -Ast $buildCall
  if (-not [object]::ReferenceEquals($buildCallParentIf, $buildIf)) {
    throw 'build_release.ps1 test_all.ps1 call must not be hidden in a nested conditional.'
  }
  Assert-TestAllCallFailureGuard `
    -Block $buildBlock `
    -Call $buildCall `
    -Message 'build_release.ps1 must fail closed immediately after test_all.ps1 fails.'

  $packageIf = Get-PowerShellIfWithCondition `
    -Ast (Get-PowerShellAst -Path $PackagePath) `
    -NormalizedCondition '-not$SkipBuild' `
    -Message 'package_release.ps1 must retain a real -not $SkipBuild AST branch.'
  $packageInFunction = Test-PowerShellAstHasFunctionAncestor -Ast $packageIf
  $packageParentIf = Get-NearestPowerShellIfAncestor -Ast $packageIf
  if ($packageInFunction -or $null -ne $packageParentIf) {
    throw 'package_release.ps1 SkipBuild branch must execute in the top-level packaging workflow.'
  }
  if ($null -eq $packageIf.ElseClause) {
    throw 'package_release.ps1 -SkipBuild must retain an explicit else validation branch.'
  }
  $packageCall = Get-TestAllCommandInBlock `
    -Block $packageIf.ElseClause `
    -Message 'package_release.ps1 -SkipBuild else branch must invoke test_all.ps1.'
  $packageCallParentIf = Get-NearestPowerShellIfAncestor -Ast $packageCall
  if (-not [object]::ReferenceEquals($packageCallParentIf, $packageIf)) {
    throw 'package_release.ps1 SkipBuild validation must not be hidden in a nested conditional.'
  }
  Assert-TestAllCallFailureGuard `
    -Block $packageIf.ElseClause `
    -Call $packageCall `
    -Message 'package_release.ps1 must fail closed immediately after SkipBuild validation fails.'
}

function Get-TextScopeBetween {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Text,
    [Parameter(Mandatory = $true)]
    [string]$StartToken,
    [Parameter(Mandatory = $true)]
    [string]$EndToken,
    [Parameter(Mandatory = $true)]
    [string]$Message
  )

  $start = $Text.IndexOf($StartToken, [StringComparison]::Ordinal)
  if ($start -lt 0) {
    throw $Message
  }
  $end = $Text.IndexOf(
    $EndToken,
    $start + $StartToken.Length,
    [StringComparison]::Ordinal
  )
  if ($end -le $start) {
    throw $Message
  }
  return $Text.Substring($start, $end - $start)
}

function Remove-CStyleComments {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Text
  )

  $withoutBlocks = [regex]::Replace($Text, '/\*.*?\*/', '', 'Singleline')
  return [regex]::Replace($withoutBlocks, '//.*$', '', 'Multiline')
}

function Assert-TransactionalWriterTargetValidation {
  param(
    [Parameter(Mandatory = $true)]
    [string]$WriteNewPath,
    [Parameter(Mandatory = $true)]
    [string]$ValidationPath,
    [Parameter(Mandatory = $true)]
    [string]$TestPath
  )

  $source = Read-TextFile -Path $WriteNewPath
  $writeNew = Remove-CStyleComments -Text (Get-TextScopeBetween `
      -Text $source `
      -StartToken 'Future<ToolboxCryptoFileWriteResult> writeNew({' `
      -EndToken 'Future<File> cryptoWriterValidateNewTarget(' `
      -Message 'Transactional writer writeNew function scope is missing.')
  $validationCall = [regex]::Match(
    $writeNew,
    'cryptoWriterValidateNewTarget\s*\(\s*target\s*,'
  )
  if (-not $validationCall.Success) {
    throw 'Transactional writer writeNew must delegate to strict target validation.'
  }
  $pendingCreation = $writeNew.IndexOf(
    'cryptoWriterCreatePendingSibling(',
    [StringComparison]::Ordinal
  )
  if ($pendingCreation -lt 0 -or $validationCall.Index -ge $pendingCreation) {
    throw 'Transactional writer target validation must run before every filesystem mutation.'
  }

  $targetValidation = Remove-CStyleComments -Text (Get-TextScopeBetween `
      -Text $source `
      -StartToken 'Future<File> cryptoWriterValidateNewTarget(' `
      -EndToken 'Future<void> cryptoWriterPersistNewBytes({' `
      -Message 'Transactional writer target-validation scope is missing.')
  $validation = [regex]::Match(
    $targetValidation,
    'if\s*\(\s*!cryptoWriterIsSafeAbsoluteTargetPath\s*\(\s*target\.path\s*\)\s*\)'
  )
  if (-not $validation.Success) {
    throw 'Transactional writer target validation must execute strict absolute target and leaf validation.'
  }
  $firstAwait = $targetValidation.IndexOf('await ', [StringComparison]::Ordinal)
  if ($firstAwait -ge 0 -and $validation.Index -ge $firstAwait) {
    throw 'Transactional writer target validation must run before any asynchronous filesystem-capable work.'
  }

  $validationSource = Read-TextFile -Path $ValidationPath
  $absoluteValidator = Remove-CStyleComments -Text (Get-TextScopeBetween `
      -Text $validationSource `
      -StartToken 'bool cryptoWriterIsSafeAbsoluteTargetPath(String value)' `
      -EndToken 'bool cryptoWriterHasSafePathUnicode(String value)' `
      -Message 'Transactional writer absolute-target validator scope is missing.')
  foreach ($requiredPattern in @(
      '!path\.isAbsolute\s*\(\s*value\s*\)',
      '!cryptoWriterIsSafeLeafName\s*\(\s*path\.basename\s*\(\s*value\s*\)\s*\)'
    )) {
    if (-not [regex]::IsMatch($absoluteValidator, $requiredPattern)) {
      throw 'Transactional writer absolute-target validation must bind an absolute path to a strict basename check.'
    }
  }

  $leafValidator = Remove-CStyleComments -Text $validationSource
  foreach ($requiredLeafToken in @(
      'codeUnit == 0x3a',
      "stem == 'CON'",
      'cryptoWriterWindowsReservedDeviceStem.hasMatch(stem)',
      'codeUnit >= 0x202a && codeUnit <= 0x202e',
      'codeUnit >= 0x2066 && codeUnit <= 0x2069'
    )) {
    if (-not $leafValidator.Contains($requiredLeafToken)) {
      throw "Transactional writer strict leaf validator is missing: $requiredLeafToken"
    }
  }

  $testCode = Remove-CStyleComments -Text (Read-TextFile -Path $TestPath)
  foreach ($testName in @(
      'rejects deceptive and platform-special leaf names before mutation',
      'rejects unsafe direct target paths before filesystem mutation'
    )) {
    $testPattern = "test\s*\(\s*'" + [regex]::Escape($testName) + "'"
    if (-not [regex]::IsMatch($testCode, $testPattern)) {
      throw "Transactional writer validation regression is missing: $testName"
    }
  }
  foreach ($hostileCase in @(
      "'report:stream.bin'",
      "'CON.txt'",
      "'LPT1.bin'",
      "'bidirectional\u202Etxt.bin'",
      'unsafe-device-path.bin'
    )) {
    if (-not $testCode.Contains($hostileCase)) {
      throw "Transactional writer must retain ADS/device/Bidi coverage: $hostileCase"
    }
  }
}

function Assert-ReleaseWrapperCommandAllowList {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path
  )

  $commands = Get-PowerShellCommandAsts -Ast (Get-PowerShellAst -Path $Path)
  $allowedNames = @('Set-StrictMode', 'Join-Path', 'Invoke-CvtRelease')
  foreach ($command in $commands) {
    $name = $command.GetCommandName()
    if ($command.InvocationOperator -eq 'Dot' -and $null -eq $name) {
      continue
    }
    if ($allowedNames -notcontains $name) {
      throw "Release wrapper contains an unexpected command '$name': $Path"
    }
  }
}

function Require-ReleaseWrapper {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Target
  )

  Assert-ReleaseWrapperCommandAllowList -Path $Path
  $commands = Get-PowerShellCommandAsts -Ast (Get-PowerShellAst -Path $Path)
  $dotSourcesCommonHelper = $false
  foreach ($command in $commands) {
    if ($command.InvocationOperator -eq 'Dot' -and
        $command.Extent.Text.Contains('release_common.ps1')) {
      $dotSourcesCommonHelper = $true
    }
  }
  if (-not $dotSourcesCommonHelper) {
    throw "Release wrapper must dot-source the common release helper: $Path"
  }
  Require-PowerShellCommand `
    -Path $Path `
    -Name 'Invoke-CvtRelease' `
    -Arguments @('-Target', "'$Target'") `
    -Message "Release wrapper must use the centralized dispatcher and pin target '$Target': $Path"
  $forwardsUnsignedIntent = $false
  foreach ($command in $commands) {
    if ($command.GetCommandName() -ne 'Invoke-CvtRelease') {
      continue
    }
    foreach ($element in $command.CommandElements) {
      if ($element.Extent.Text.StartsWith('-AllowUnsignedDevelopmentRelease:')) {
        $forwardsUnsignedIntent = $true
      }
    }
  }
  if (-not $forwardsUnsignedIntent) {
    throw "Release wrapper must forward unsigned-development release intent: $Path"
  }
  Forbid-PowerShellCommand `
    -Path $Path `
    -Name 'flutter' `
    -Message "Release wrapper must not bypass build_release/package_release gates: $Path"
}

Export-ModuleMember -Function *
