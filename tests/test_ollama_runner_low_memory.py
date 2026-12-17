from tools.ollama_runner_low_memory import rewrite_arguments


def test_runner_rewrites_cpu_load_and_removes_projector() -> None:
    arguments = [
        "--model",
        "/models/main.gguf",
        "--mmproj",
        "/models/projector.gguf",
        "--load-mode",
        "none",
        "-c",
        "2048",
    ]

    rewritten = rewrite_arguments(arguments)

    assert rewritten == [
        "--model",
        "/models/main.gguf",
        "--load-mode",
        "mmap",
        "-c",
        "2048",
        "--no-mmproj",
    ]


def test_runner_leaves_device_discovery_arguments_unchanged() -> None:
    arguments = ["--list-devices"]

    assert rewrite_arguments(arguments) == arguments


def test_runner_supports_short_and_auto_projector_options() -> None:
    assert rewrite_arguments(["-mm", "projector.gguf", "-lm", "none"]) == [
        "-lm",
        "mmap",
        "--no-mmproj",
    ]
    assert rewrite_arguments(["--mmproj-auto"]) == ["--no-mmproj"]
