"""The README's demo video and its animated preview (OS-013, OS-015), from the operator's take.

``e2e/operators/video/demo-video.op.ts`` records the take (Playwright's own VP9 WebM of
the page alone), its timeline and the narration track (Opus, ``narration.webm``). This
step:

1. refuses a take in which a scene is shorter than its spoken line (``narrate.py``'s
   ``narration.json``), then trims the take to its scenes and encodes it again with
   Playwright's own ffmpeg build (LGPL-2.1, installed by ``playwright install chromium``; no
   GPL tool, nothing new to install, NFR-10), without metadata, into
   ``docs/media/knots-demo.webm``, with the narration track copied in under the same trim;
2. extracts frames at 960 x 540 and writes ``docs/media/knots-demo.gif`` with Pillow
   (already in the lockfile), one shared palette, no dithering, the encoder's noise
   removed and unchanged pixels transparent, so a still screen costs next to nothing; at
   double speed, 6 frames per video second, or 5 or 4 when a higher rate would pass the
   preview's target of 7.5 MB, a margin under its limit;
3. saves one still per scene and one per pointer mark (every click and every highlighted
   element) under the work folder for the reviewer.

The preview stays silent: a GIF has no sound.

The limits of the issue are hard: a preview over 8 MB or a video over 20 MB fails the
step and is never trimmed silently.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from narrate import Narration
from PIL import Image, ImageChops, ImageFilter, ImageStat
from pydantic import BaseModel, ConfigDict, Field

ROOT: Final = Path(__file__).resolve().parents[2]
WORK: Final = ROOT / "var" / "demo-video"
MEDIA: Final = ROOT / "docs" / "media"

PREVIEW_LIMIT_BYTES: Final = 8 * 1024 * 1024
PREVIEW_TARGET_BYTES: Final = 7_500_000
"""The preview's own ceiling, a margin under the issue's limit (OS-015 review)."""
VIDEO_LIMIT_BYTES: Final = 20 * 1024 * 1024

PREVIEW_WIDTH: Final = 960
PREVIEW_HEIGHT: Final = 540
PREVIEW_SPEED: Final = 2
PREVIEW_RATES: Final = (6, 5, 4)
PALETTE_COLOURS: Final = 255
TRANSPARENT_INDEX: Final = 255
NOISE_LEVEL: Final = 8
NEIGHBOURHOOD: Final = 3
PALETTE_SAMPLES: Final = 24

VIDEO_CRF: Final = 36
LEAD_SECONDS: Final = 0.3
TAIL_SECONDS: Final = 0.3

BAND_HEIGHT: Final = 96
"""``CAPTION_BAND_PX`` of ``e2e/operators/video/geometry.ts``: where the captions show."""
BAND_SAMPLE_SIZE: Final = (320, 24)
BAND_FPS: Final = 25
CAPTION_CHANGE_LEVEL: Final = 4.0
CAPTION_MATCH_SECONDS: Final = 1.0
MIN_CAPTION_MATCHES: Final = 3
POINTER_STILL_LEAD_SECONDS: Final = 0.15
"""The pointer rests on its target for a moment before the mark; its still shows that
moment, never the page after the click."""

FFMPEG_NAMES: Final = {"linux": "ffmpeg-linux", "darwin": "ffmpeg-mac", "win32": "ffmpeg-win64.exe"}
FFMPEG_FOLDER: Final = re.compile(r"^ffmpeg-(\d+)$")
STREAM_LINE: Final = re.compile(r"^\s*Stream #\d+:\d+.*$", re.MULTILINE)
LABEL_SLUG: Final = re.compile(r"[^a-z0-9]+")


class SceneMark(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    id: str = Field(pattern=r"^[a-z]+$")
    start_seconds: float = Field(alias="startSeconds", ge=0)
    caption_seconds: float = Field(alias="captionSeconds", ge=0)
    end_seconds: float = Field(alias="endSeconds", ge=0)


class PointerMark(BaseModel):
    """A moment the drawn pointer rested on a target: a click or a highlighted element."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scene: str = Field(pattern=r"^[a-z]+$")
    label: str = Field(pattern=r"^[A-Za-z0-9 #-]+$")
    seconds: float = Field(ge=0)


class Timeline(BaseModel):
    """The operator's ``timeline.json``: seconds from the first frame of the take."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    take_seconds: float = Field(alias="takeSeconds", gt=0)
    scenes: tuple[SceneMark, ...] = Field(min_length=1)
    pointers: tuple[PointerMark, ...] = ()


class FileTooLargeError(Exception):
    """A file over the issue's limit; the message names the file and both sizes."""


class SceneTooShortError(Exception):
    """A scene of the take ended before its spoken line; the message names each one."""


class NoNarrationError(Exception):
    """The built video carries no Opus audio stream."""


class ClockError(Exception):
    """Too few captions were found in the take to tie its frames to the timeline."""


def band_changes(frames: Sequence[Image.Image], fps: int) -> list[float]:
    """The moments, in seconds of the take, at which the caption band changed: a new
    caption, or the band hidden while a page loads."""
    changes: list[float] = []
    for index in range(1, len(frames)):
        difference = ImageChops.difference(frames[index], frames[index - 1]).convert("L")
        if ImageStat.Stat(difference).mean[0] > CAPTION_CHANGE_LEVEL:
            changes.append(index / fps)
    return changes


def clock_offset(timeline: Timeline, changes: Sequence[float]) -> float:
    """How much later (positive) or earlier a moment of the timeline shows in the take:
    the median gap between each caption and the band change nearest to it. Playwright's
    video starts its own clock, so the narration and the stills are tied to the frames
    the viewer sees, not to the operator's clock."""
    gaps = sorted(
        nearest - mark.caption_seconds
        for mark in timeline.scenes
        if changes
        and abs(
            (nearest := min(changes, key=lambda moment: abs(moment - mark.caption_seconds)))
            - mark.caption_seconds
        )
        <= CAPTION_MATCH_SECONDS
    )
    if len(gaps) < MIN_CAPTION_MATCHES:
        raise ClockError(f"only {len(gaps)} captions found in the take")
    middle = len(gaps) // 2
    return gaps[middle] if len(gaps) % 2 else (gaps[middle - 1] + gaps[middle]) / 2


def narration_window(trim_start: float, offset: float) -> tuple[float, float]:
    """Where the narration track (on the timeline's clock) starts for the trimmed video:
    the delay to put before it and the point to start it from."""
    seek = trim_start - offset
    return (max(0.0, -seek), max(0.0, seek))


def scene_shortfalls(timeline: Timeline, narration: Narration) -> list[str]:
    """Every scene whose line, started with its caption, would still be speaking when the
    next caption appears (or the take ends). Empty when every scene lasts as long as its
    line (OS-015)."""
    lengths = {line.id: line.seconds for line in narration.lines}
    problems: list[str] = []
    for index, mark in enumerate(timeline.scenes):
        line = lengths.get(mark.id)
        if line is None:
            problems.append(f"{mark.id}: no spoken line")
            continue
        following = timeline.scenes[index + 1] if index + 1 < len(timeline.scenes) else None
        until = following.caption_seconds if following is not None else mark.end_seconds
        available = until - mark.caption_seconds
        if available < line:
            problems.append(f"{mark.id}: {available:.2f} s for a line of {line:.2f} s")
    return problems


def ffmpeg_in(cache: Path, platform: str) -> Path:
    """Playwright's ffmpeg build in its browser cache, the newest when there are several."""
    name = FFMPEG_NAMES.get(platform)
    if name is None:
        raise FileNotFoundError(f"no Playwright ffmpeg build for the platform {platform}")
    found = sorted(
        (int(match.group(1)), folder / name)
        for folder in (cache.iterdir() if cache.is_dir() else ())
        if (match := FFMPEG_FOLDER.match(folder.name)) and (folder / name).is_file()
    )
    if not found:
        raise FileNotFoundError(
            f"Playwright's ffmpeg is not in {cache}: run "
            "pnpm --filter @vibesoar/e2e exec playwright install chromium"
        )
    return found[-1][1]


def playwright_cache(environ: dict[str, str], home: Path) -> Path:
    """Where ``playwright install`` puts its downloads (its own default on Linux and macOS)."""
    configured = environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
    if configured not in ("", "0"):
        return Path(configured)
    if sys.platform == "darwin":
        return home / "Library" / "Caches" / "ms-playwright"
    return home / ".cache" / "ms-playwright"


def trim_window(timeline: Timeline, offset: float = 0.0) -> tuple[float, float]:
    """Start (in seconds of the take) and length of the part that holds the scenes."""
    start = timeline.scenes[0].start_seconds - LEAD_SECONDS
    end = timeline.scenes[-1].end_seconds + TAIL_SECONDS
    return max(0.0, start + offset), end - start


def still_seconds(mark: SceneMark, trim_start: float, offset: float = 0.0) -> float:
    """Two thirds into the scene, in the trimmed video (``storyboard.ts`` stillSeconds)."""
    return (
        mark.start_seconds + (mark.end_seconds - mark.start_seconds) * 2 / 3 + offset - trim_start
    )


def pointer_still_seconds(mark: PointerMark, trim_start: float, offset: float = 0.0) -> float:
    """The moment the pointer rests on its target, in the trimmed video."""
    return max(0.0, mark.seconds - POINTER_STILL_LEAD_SECONDS + offset - trim_start)


def frame_ms(rate: int, speed: int) -> int:
    """How long a preview frame shows, in GIF's 10 ms steps."""
    return max(20, round(1000 / (rate * speed) / 10) * 10)


def shared_palette(frames: Sequence[Image.Image]) -> Image.Image:
    """One palette for every frame, from a sample across the whole take."""
    step = max(1, len(frames) // PALETTE_SAMPLES)
    sample = list(frames[::step])
    width, height = sample[0].size
    sheet = Image.new("RGB", (width, height * len(sample)))
    for index, frame in enumerate(sample):
        sheet.paste(frame, (0, height * index))
    return sheet.quantize(colors=PALETTE_COLOURS, method=Image.Quantize.MEDIANCUT)


def steady(frames: Sequence[Image.Image]) -> list[Image.Image]:
    """The frames with the encoder's noise removed: a pixel takes its new value only where
    the picture changed by more than ``NOISE_LEVEL`` (with its neighbours, so text edges
    change together). A still screen then gives identical frames, which cost nothing."""
    changed = [0] * (NOISE_LEVEL + 1) + [255] * (255 - NOISE_LEVEL)
    kept = [frames[0]]
    for frame in frames[1:]:
        previous = kept[-1]
        mask = (
            ImageChops.difference(frame, previous)
            .convert("L")
            .point(changed)
            .filter(ImageFilter.MaxFilter(NEIGHBOURHOOD))
        )
        kept.append(previous if mask.getbbox() is None else Image.composite(frame, previous, mask))
    return kept


def unchanged_mask(frame: Image.Image, previous: Image.Image) -> Image.Image:
    """White where the frame repeats the previous one exactly."""
    identical = [255] + [0] * 255
    return ImageChops.difference(frame, previous).convert("L").point(identical)


def write_gif(frame_files: Sequence[Path], out: Path, duration_ms: int) -> int:
    """The animated preview, looping, with no comment or other metadata; returns its size.

    Every frame after the first draws only what changed: the pixels that repeat the
    previous frame are transparent (``TRANSPARENT_INDEX``) and the frames are never
    disposed, so the moving cursor or a new dialog costs its own pixels, not a screen."""
    if not frame_files:
        raise ValueError("no frames for the preview")
    rgb = steady([Image.open(path).convert("RGB") for path in frame_files])
    palette = shared_palette(rgb)
    frames: list[Image.Image] = []
    for index, frame in enumerate(rgb):
        indexed = frame.quantize(palette=palette, dither=Image.Dither.NONE)
        if index > 0:
            indexed.paste(TRANSPARENT_INDEX, mask=unchanged_mask(frame, rgb[index - 1]))
        indexed.info.clear()
        indexed.info["transparency"] = TRANSPARENT_INDEX
        frames.append(indexed)
    out.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        out,
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=duration_ms,
        loop=0,
        optimize=False,
        disposal=1,
        transparency=TRANSPARENT_INDEX,
    )
    return out.stat().st_size


def within(path: Path, limit: int) -> int:
    size = path.stat().st_size
    if size > limit:
        raise FileTooLargeError(f"{path.name} is {size} bytes, over the limit of {limit} bytes")
    return size


def run(ffmpeg: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - Playwright's ffmpeg with this script's own arguments, no shell
        [str(ffmpeg), "-hide_banner", "-loglevel", "error", "-y", *args],
        check=True,
    )


def encode_video(
    ffmpeg: Path, take: Path, narration_track: Path, timeline: Timeline, out: Path, offset: float
) -> float:
    """The trimmed take, encoded again, with the narration's Opus packets copied in so that
    each line starts with its caption as the take shows it (``clock_offset``)."""
    start, length = trim_window(timeline, offset)
    delay, seek = narration_window(start, offset)
    out.parent.mkdir(parents=True, exist_ok=True)
    run(
        ffmpeg,
        "-ss",
        f"{start:.3f}",
        "-t",
        f"{length:.3f}",
        "-i",
        str(take),
        "-itsoffset",
        f"{delay:.3f}",
        "-ss",
        f"{seek:.3f}",
        "-t",
        f"{length:.3f}",
        "-i",
        str(narration_track),
        "-map",
        "0:v:0",
        "-map",
        "1:a:0",
        "-map_metadata",
        "-1",
        "-fflags",
        "+bitexact",
        "-flags:v",
        "+bitexact",
        "-c:a",
        "copy",
        "-c:v",
        "libvpx-vp9",
        "-b:v",
        "0",
        "-crf",
        str(VIDEO_CRF),
        "-deadline",
        "good",
        "-cpu-used",
        "2",
        "-row-mt",
        "1",
        str(out),
    )
    return start


def extract_frames(ffmpeg: Path, video: Path, rate: int, folder: Path) -> list[Path]:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    run(
        ffmpeg,
        "-i",
        str(video),
        "-r",
        str(rate),
        "-vf",
        f"scale={PREVIEW_WIDTH}:{PREVIEW_HEIGHT}",
        str(folder / "%05d.png"),
    )
    return sorted(folder.glob("*.png"))


def streams(ffmpeg: Path, video: Path) -> list[str]:
    """The video's streams as ffmpeg describes them (Playwright's build has no ffprobe)."""
    described = subprocess.run(  # noqa: S603 - Playwright's ffmpeg with this script's own arguments, no shell
        [str(ffmpeg), "-hide_banner", "-i", str(video)],
        check=False,
        capture_output=True,
        text=True,
    )
    return [line.strip() for line in STREAM_LINE.findall(described.stderr)]


def require_narration(described: Sequence[str]) -> None:
    if not any("Audio: opus" in line for line in described):
        raise NoNarrationError("the video carries no Opus narration track")


def slug(label: str) -> str:
    return LABEL_SLUG.sub("-", label.lower()).strip("-")


def measure_offset(ffmpeg: Path, take: Path, timeline: Timeline, work: Path) -> float:
    """``clock_offset`` of the take, from its caption band at ``BAND_FPS``."""
    folder = work / "band"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    width, height = BAND_SAMPLE_SIZE
    run(
        ffmpeg,
        "-i",
        str(take),
        "-r",
        str(BAND_FPS),
        "-vf",
        f"crop=iw:{BAND_HEIGHT}:0:ih-{BAND_HEIGHT},scale={width}:{height}",
        str(folder / "%05d.png"),
    )
    frames = [Image.open(path).convert("RGB") for path in sorted(folder.glob("*.png"))]
    return clock_offset(timeline, band_changes(frames, BAND_FPS))


def write_pointer_stills(
    ffmpeg: Path, video: Path, timeline: Timeline, trim_start: float, offset: float, folder: Path
) -> list[Path]:
    """One still per pointer mark: the frame in which the pointer rests on its target."""
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    stills: list[Path] = []
    for index, mark in enumerate(timeline.pointers, start=1):
        still = folder / f"{index:02d}-{mark.scene}-{slug(mark.label)}.png"
        at = pointer_still_seconds(mark, trim_start, offset)
        run(ffmpeg, "-ss", f"{at:.3f}", "-i", str(video), "-frames:v", "1", str(still))
        stills.append(still)
    return stills


def write_stills(
    ffmpeg: Path, video: Path, timeline: Timeline, trim_start: float, offset: float, folder: Path
) -> list[Path]:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    stills: list[Path] = []
    for index, mark in enumerate(timeline.scenes, start=1):
        still = folder / f"{index:02d}-{mark.id}.png"
        at = max(0.0, still_seconds(mark, trim_start, offset))
        run(ffmpeg, "-ss", f"{at:.3f}", "-i", str(video), "-frames:v", "1", str(still))
        stills.append(still)
    return stills


def build_preview(ffmpeg: Path, video: Path, work: Path, out: Path) -> tuple[int, int]:
    """The preview at the highest rate that stays under its target; returns the rate and
    the size. Only the frame rate gives way, never the video."""
    for rate in PREVIEW_RATES:
        frames = extract_frames(ffmpeg, video, rate, work / f"frames-{rate}fps")
        size = write_gif(frames, out, frame_ms(rate, PREVIEW_SPEED))
        if size <= PREVIEW_TARGET_BYTES:
            return rate, size
    return PREVIEW_RATES[-1], within(out, PREVIEW_TARGET_BYTES)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--work", type=Path, default=WORK)
    parser.add_argument("--video", type=Path, default=MEDIA / "knots-demo.webm")
    parser.add_argument("--preview", type=Path, default=MEDIA / "knots-demo.gif")
    args = parser.parse_args(argv)
    work: Path = args.work
    video: Path = args.video
    preview: Path = args.preview

    timeline = Timeline.model_validate_json((work / "timeline.json").read_text())
    narration = Narration.model_validate_json((work / "narration" / "narration.json").read_text())
    shortfalls = scene_shortfalls(timeline, narration)
    if shortfalls:
        raise SceneTooShortError("; ".join(shortfalls))
    ffmpeg = ffmpeg_in(playwright_cache(dict(os.environ), Path.home()), sys.platform)
    offset = measure_offset(ffmpeg, work / "take.webm", timeline, work)
    trim_start = encode_video(
        ffmpeg, work / "take.webm", work / "narration.webm", timeline, video, offset
    )
    video_size = within(video, VIDEO_LIMIT_BYTES)
    described = streams(ffmpeg, video)
    require_narration(described)
    rate, preview_size = build_preview(ffmpeg, video, work, preview)
    stills = write_stills(ffmpeg, video, timeline, trim_start, offset, work / "scenes")
    pointer_stills = write_pointer_stills(
        ffmpeg, video, timeline, trim_start, offset, work / "clicks"
    )
    _, length = trim_window(timeline, offset)
    sys.stdout.write(
        f"video {video.name}: {video_size} bytes, {length:.1f} s, "
        f"the take's clock {offset:+.2f} s from the operator's\n"
        + "".join(f"  {line}\n" for line in described)
        + f"preview {preview.name}: {preview_size} bytes, {rate} fps at {PREVIEW_SPEED}x\n"
        f"stills: {len(stills)} in {work / 'scenes'}, "
        f"{len(pointer_stills)} pointer marks in {work / 'clicks'}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
