# Put the animated cover (revenant-cover.mp4) full-screen on slide 1 of an exported deck, set to start
# by itself and loop, and save a copy next to it: "<name>-with-animation.pptx".
#   powershell -ExecutionPolicy Bypass -File .\add-cover-video.ps1 -Pptx "$env:USERPROFILE\Downloads\Revenant.pptx"
param(
    [Parameter(Mandatory = $true)][string]$Pptx,
    [string]$Video = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Video) { $Video = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'revenant-cover.mp4' }
$pptxPath = (Resolve-Path $Pptx).Path
$videoPath = (Resolve-Path $Video).Path
$out = Join-Path (Split-Path $pptxPath) ([IO.Path]::GetFileNameWithoutExtension($pptxPath) + '-with-animation.pptx')

$app = New-Object -ComObject PowerPoint.Application
try {
    $pres = $app.Presentations.Open($pptxPath, 0, 0, 0)   # read-write, not untitled, no window
    $slide = $pres.Slides.Item(1)
    $w = $pres.PageSetup.SlideWidth
    $h = $pres.PageSetup.SlideHeight
    # Embedded (not linked), so the .pptx carries the video with it.
    $movie = $slide.Shapes.AddMediaObject2($videoPath, 0, -1, 0, 0, $w, $h)
    $movie.Name = 'Revenant cover animation'
    $play = $movie.AnimationSettings.PlaySettings
    $play.PlayOnEntry = -1          # starts by itself when the slide shows
    $play.LoopUntilStopped = -1     # loops until you move on
    $play.HideWhileNotPlaying = 0
    $pres.SaveAs($out)
    $pres.Close()
    "saved $out"
}
finally {
    $app.Quit()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($app)
}
