"""The build step of the README's demo video (OS-013, OS-015) on synthetic frames and timelines.
Playwright's ffmpeg is never run here: the recording needs a live stack (``make demo-video``)."""

from pathlib import Path

import knots_video
import pytest
from narrate import Narration
from PIL import Image
from pydantic import ValidationError

GIF_COMMENT_EXTENSION = b"\x21\xfe"
GIF_APPLICATION_EXTENSION = b"\x21\xff"
NETSCAPE_LOOP = b"NETSCAPE2.0"


def _timeline(*scenes: tuple[str, float, float]) -> knots_video.Timeline:
    return knots_video.Timeline.model_validate(
        {
            "takeSeconds": scenes[-1][2] - scenes[0][1],
            "scenes": [
                {"id": name, "startSeconds": start, "captionSeconds": start, "endSeconds": end}
                for name, start, end in scenes
            ],
        }
    )


def _frames(folder: Path, count: int) -> list[Path]:
    """A still screen with a moving square, like a cursor gliding over the UI."""
    folder.mkdir()
    files: list[Path] = []
    for index in range(count):
        frame = Image.new("RGB", (160, 90), (241, 245, 249))
        frame.paste((15, 23, 42), (0, 70, 160, 90))
        frame.paste((245, 158, 11), (10 + index * 6, 30, 22 + index * 6, 42))
        path = folder / f"{index:05d}.png"
        frame.save(path, pnginfo=None)
        files.append(path)
    return files


def test_the_trim_keeps_every_scene_with_a_short_margin() -> None:
    timeline = _timeline(("queue", 1.2, 8.0), ("alert", 8.0, 20.0), ("end", 20.0, 24.5))
    start, length = knots_video.trim_window(timeline)
    assert start == pytest.approx(0.9)
    assert length == pytest.approx(24.8 - 0.9)


def test_the_trim_never_starts_before_the_take() -> None:
    start, _ = knots_video.trim_window(_timeline(("queue", 0.1, 5.0)))
    assert start == 0.0


def test_a_still_is_two_thirds_into_its_scene_of_the_trimmed_video() -> None:
    mark = knots_video.SceneMark.model_validate(
        {"id": "alert", "startSeconds": 10.0, "captionSeconds": 10.5, "endSeconds": 16.0}
    )
    assert knots_video.still_seconds(mark, trim_start=2.0) == pytest.approx(12.0)


def test_the_timeline_is_validated() -> None:
    with pytest.raises(ValidationError):
        knots_video.Timeline.model_validate({"takeSeconds": 10, "scenes": []})
    with pytest.raises(ValidationError):
        knots_video.Timeline.model_validate(
            {
                "takeSeconds": 10,
                "scenes": [{"id": "x", "startSeconds": -1, "captionSeconds": 0, "endSeconds": 2}],
            }
        )
    with pytest.raises(ValidationError):
        knots_video.Timeline.model_validate(
            {
                "takeSeconds": 10,
                "scenes": [
                    {"id": "queue", "startSeconds": 0, "captionSeconds": 0, "endSeconds": 2}
                ],
                "host": "anything",
            }
        )


def test_frames_show_in_gif_steps_at_double_speed() -> None:
    assert knots_video.frame_ms(6, 2) == 80
    assert knots_video.frame_ms(4, 2) == 120


def test_the_preview_loops_and_carries_no_comment(tmp_path: Path) -> None:
    out = tmp_path / "preview.gif"
    files = _frames(tmp_path / "frames", 12)
    size = knots_video.write_gif(files, out, knots_video.frame_ms(6, 2))
    data = out.read_bytes()
    assert size == len(data)
    assert data.startswith(b"GIF89a")
    assert GIF_COMMENT_EXTENSION not in data
    assert data.count(GIF_APPLICATION_EXTENSION) == 1
    assert NETSCAPE_LOOP in data
    with Image.open(out) as gif:
        assert getattr(gif, "n_frames", 1) == 12
        assert gif.size == (160, 90)
        assert gif.info.get("duration") == 80
        assert "comment" not in gif.info


def test_a_still_screen_costs_next_to_nothing(tmp_path: Path) -> None:
    folder = tmp_path / "frames"
    folder.mkdir()
    still = Image.new("RGB", (320, 180), (241, 245, 249))
    files = []
    for index in range(30):
        path = folder / f"{index:05d}.png"
        still.save(path)
        files.append(path)
    one = knots_video.write_gif(files[:1], tmp_path / "one.gif", 80)
    thirty = knots_video.write_gif(files, tmp_path / "thirty.gif", 80)
    assert thirty < one + 30 * 64


def test_no_frames_no_preview(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no frames"):
        knots_video.write_gif([], tmp_path / "preview.gif", 80)


def test_a_file_over_its_limit_fails_and_names_both_sizes(tmp_path: Path) -> None:
    big = tmp_path / "knots-demo.webm"
    big.write_bytes(b"\0" * 2048)
    assert knots_video.within(big, 2048) == 2048
    with pytest.raises(
        knots_video.FileTooLargeError, match=r"knots-demo\.webm is 2048 bytes.*1024"
    ):
        knots_video.within(big, 1024)


def test_the_limits_are_the_issues() -> None:
    assert knots_video.PREVIEW_LIMIT_BYTES == 8 * 1024 * 1024
    assert knots_video.VIDEO_LIMIT_BYTES == 20 * 1024 * 1024
    assert knots_video.PREVIEW_RATES == (6, 5, 4)
    assert knots_video.PREVIEW_TARGET_BYTES < knots_video.PREVIEW_LIMIT_BYTES


def test_playwrights_newest_ffmpeg_is_found(tmp_path: Path) -> None:
    for build in ("1011", "1013", "1009"):
        folder = tmp_path / f"ffmpeg-{build}"
        folder.mkdir()
        (folder / "ffmpeg-linux").write_bytes(b"")
    (tmp_path / "chromium-1248").mkdir()
    found = knots_video.ffmpeg_in(tmp_path, "linux")
    assert found == tmp_path / "ffmpeg-1013" / "ffmpeg-linux"


def test_a_missing_ffmpeg_names_the_install_command(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="playwright install chromium"):
        knots_video.ffmpeg_in(tmp_path, "linux")
    with pytest.raises(FileNotFoundError, match="platform plan9"):
        knots_video.ffmpeg_in(tmp_path, "plan9")


def test_the_browsers_path_of_playwright_wins(tmp_path: Path) -> None:
    configured = knots_video.playwright_cache(
        {"PLAYWRIGHT_BROWSERS_PATH": str(tmp_path)}, Path("/home/someone")
    )
    assert configured == tmp_path
    default = knots_video.playwright_cache({}, Path("/home/someone"))
    assert default.name == "ms-playwright"


def test_encoder_noise_is_steadied_and_a_real_change_kept() -> None:
    first = Image.new("RGB", (40, 20), (241, 245, 249))
    noisy = first.copy()
    noisy.putpixel((5, 5), (241 + knots_video.NOISE_LEVEL, 245, 249))
    changed = noisy.copy()
    changed.paste((15, 23, 42), (20, 5, 30, 15))
    steadied = knots_video.steady([first, noisy, changed])
    assert steadied[1].tobytes() == first.tobytes()
    assert steadied[2].getpixel((25, 10)) == (15, 23, 42)
    assert steadied[2].getpixel((5, 5)) == (241, 245, 249)


def test_the_decoded_preview_shows_every_frame_as_drawn(tmp_path: Path) -> None:
    files = _frames(tmp_path / "frames", 8)
    out = tmp_path / "preview.gif"
    knots_video.write_gif(files, out, 80)
    with Image.open(out) as gif:
        for index, source in enumerate(files):
            gif.seek(index)
            decoded = gif.convert("RGB")
            with Image.open(source) as expected:
                assert decoded.tobytes() == expected.convert("RGB").tobytes()


def _narration(**seconds: float) -> Narration:
    return Narration.model_validate(
        {
            "sampleRate": 22050,
            "lines": [
                {"id": name, "file": f"{name}.wav", "seconds": length}
                for name, length in seconds.items()
            ],
        }
    )


def _captioned(*scenes: tuple[str, float, float, float]) -> knots_video.Timeline:
    return knots_video.Timeline.model_validate(
        {
            "takeSeconds": scenes[-1][3] - scenes[0][1],
            "scenes": [
                {"id": name, "startSeconds": start, "captionSeconds": said, "endSeconds": end}
                for name, start, said, end in scenes
            ],
        }
    )


def test_every_scene_lasts_at_least_as_long_as_its_line() -> None:
    timeline = _captioned(("queue", 0.0, 1.0, 8.0), ("alert", 8.0, 9.5, 20.0))
    assert knots_video.scene_shortfalls(timeline, _narration(queue=8.4, alert=10.5)) == []


def test_a_scene_whose_line_runs_into_the_next_caption_is_refused() -> None:
    timeline = _captioned(("queue", 0.0, 1.0, 8.0), ("alert", 8.0, 9.0, 20.0))
    problems = knots_video.scene_shortfalls(timeline, _narration(queue=8.5, alert=10.0))
    assert problems == ["queue: 8.00 s for a line of 8.50 s"]


def test_the_last_line_must_end_before_the_take_does() -> None:
    timeline = _captioned(("end", 0.0, 1.0, 4.0))
    assert knots_video.scene_shortfalls(timeline, _narration(end=3.5)) == [
        "end: 3.00 s for a line of 3.50 s"
    ]


def test_a_scene_without_a_line_is_refused() -> None:
    timeline = _captioned(("queue", 0.0, 0.5, 4.0))
    assert knots_video.scene_shortfalls(timeline, _narration()) == ["queue: no spoken line"]


def test_a_video_without_opus_narration_is_refused() -> None:
    narrated = [
        "Stream #0:0: Video: vp9 (Profile 0), yuv420p(tv), 1280x720, 25 fps",
        "Stream #0:1: Audio: opus, 48000 Hz, mono, fltp",
    ]
    knots_video.require_narration(narrated)
    with pytest.raises(knots_video.NoNarrationError):
        knots_video.require_narration(narrated[:1])


def test_pointer_marks_name_their_still() -> None:
    timeline = knots_video.Timeline.model_validate(
        {
            "takeSeconds": 5,
            "scenes": [{"id": "alert", "startSeconds": 0, "captionSeconds": 0, "endSeconds": 5}],
            "pointers": [{"scene": "alert", "label": "context tab Endpoint", "seconds": 2.5}],
        }
    )
    assert knots_video.slug(timeline.pointers[0].label) == "context-tab-endpoint"
    assert knots_video.slug("rule #88") == "rule-88"
    with pytest.raises(ValidationError):
        knots_video.PointerMark.model_validate(
            {"scene": "alert", "label": "https://knots.example/x", "seconds": 1}
        )


def _band(text_at: int) -> Image.Image:
    band = Image.new("RGB", knots_video.BAND_SAMPLE_SIZE, (15, 23, 42))
    band.paste((248, 250, 252), (text_at, 8, text_at + 120, 16))
    return band


def test_a_new_caption_is_a_band_change_and_encoder_noise_is_not() -> None:
    quiet = _band(40)
    noisy = quiet.copy()
    noisy.putpixel((3, 3), (20, 23, 42))
    frames = [quiet, noisy, quiet, _band(100), _band(100)]
    assert knots_video.band_changes(frames, 25) == [3 / 25]


def test_the_takes_clock_is_the_median_gap_to_the_captions() -> None:
    timeline = _captioned(
        ("queue", 0.0, 0.5, 8.8),
        ("alert", 8.8, 9.65, 23.2),
        ("activity", 23.2, 24.7, 31.0),
        ("approval", 31.0, 44.9, 53.5),
        ("end", 53.5, 76.4, 84.1),
    )
    changes = [0.28, 9.4, 24.45, 44.32, 76.15, 60.0]
    assert knots_video.clock_offset(timeline, changes) == pytest.approx(-0.25)


def test_a_take_without_enough_captions_is_refused() -> None:
    timeline = _captioned(("queue", 0.0, 0.5, 8.8), ("alert", 8.8, 9.65, 23.2))
    with pytest.raises(knots_video.ClockError, match="only 2 captions"):
        knots_video.clock_offset(timeline, [0.3, 9.4, 40.0])
    with pytest.raises(knots_video.ClockError, match="only 0 captions"):
        knots_video.clock_offset(timeline, [])


def test_the_narration_starts_with_its_caption_in_the_trimmed_video() -> None:
    assert knots_video.narration_window(trim_start=2.0, offset=-0.25) == (0.0, 2.25)
    assert knots_video.narration_window(trim_start=0.0, offset=0.5) == (0.5, 0.0)


def test_the_trim_follows_the_takes_clock() -> None:
    timeline = _captioned(("queue", 1.2, 1.5, 8.0), ("end", 8.0, 8.5, 24.5))
    start, length = knots_video.trim_window(timeline, offset=-0.25)
    assert start == pytest.approx(0.65)
    assert length == pytest.approx(24.8 - 0.9)


def test_a_pointer_still_shows_the_pointer_resting_before_the_click() -> None:
    mark = knots_video.PointerMark.model_validate(
        {"scene": "action", "label": "request approval", "seconds": 41.77}
    )
    at = knots_video.pointer_still_seconds(mark, trim_start=0.0, offset=-0.25)
    assert at == pytest.approx(41.77 - knots_video.POINTER_STILL_LEAD_SECONDS - 0.25)
