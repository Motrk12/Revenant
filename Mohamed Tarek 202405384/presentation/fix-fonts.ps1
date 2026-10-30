# Switch every piece of text in a deck to Segoe UI (on every Windows PC) and save it without embedded
# fonts, so text never depends on a font the presenting PC lacks or an embedded copy that renders badly.
#   powershell -ExecutionPolicy Bypass -File .\fix-fonts.ps1 -Pptx .\Revenant-Phase1-discussion.pptx
param([Parameter(Mandatory = $true)][string]$Pptx, [string]$Font = 'Segoe UI')
$ErrorActionPreference = 'Stop'
$path = (Resolve-Path $Pptx).Path

function Set-RangeFont($range) {
    $f = $range.Font
    $f.Name = $Font
    $f.NameComplexScript = $Font
    $f.NameFarEast = $Font
}

function Fix-Shape($shape) {
    if ($shape.Type -eq 6) { foreach ($s in $shape.GroupItems) { Fix-Shape $s }; return }   # group
    if ($shape.HasTable) {
        $t = $shape.Table
        for ($r = 1; $r -le $t.Rows.Count; $r++) {
            for ($c = 1; $c -le $t.Columns.Count; $c++) {
                $cell = $t.Cell($r, $c).Shape
                if ($cell.TextFrame2.HasText) { Set-RangeFont $cell.TextFrame2.TextRange }
            }
        }
        return
    }
    if ($shape.HasTextFrame -and $shape.TextFrame2.HasText) { Set-RangeFont $shape.TextFrame2.TextRange }
}

$app = New-Object -ComObject PowerPoint.Application
try {
    $pres = $app.Presentations.Open($path, 0, 0, 0)
    foreach ($slide in $pres.Slides) { foreach ($shape in $slide.Shapes) { Fix-Shape $shape } }
    foreach ($master in @($pres.SlideMaster)) { foreach ($shape in $master.Shapes) { Fix-Shape $shape } }
    $tmp = [IO.Path]::Combine([IO.Path]::GetDirectoryName($path), [IO.Path]::GetFileNameWithoutExtension($path) + '.fixing.pptx')
    $pres.SaveAs($tmp, 24, 0)   # .pptx, fonts NOT embedded
    $names = @(); foreach ($f in $pres.Fonts) { $names += "'" + $f.Name + "'" }
    $pres.Close()
    Move-Item $tmp $path -Force
    "fixed $path; fonts now: $($names -join ', ')"
}
finally {
    $app.Quit()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($app)
}
