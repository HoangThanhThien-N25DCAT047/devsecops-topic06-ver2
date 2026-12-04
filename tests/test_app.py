"""TV1 kiểm tra ứng dụng và script tạo trạng thái demo."""
import runpy

from app import create_app


def test_health():
    response = create_app().test_client().get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_safe_configuration():
    app = create_app()
    assert not app.debug
    assert app.config["MAX_CONTENT_LENGTH"] == 16 * 1024
    assert app.test_client().get("/unknown").status_code == 404


def test_home():
    response = create_app().test_client().get("/")
    assert response.json["project"] == "Topic 06"


def test_demo_generator(tmp_path):
    namespace = runpy.run_path("scripts/demo_state.py")
    apply_state = namespace["apply_state"]
    apply_state.__globals__["ROOT"] = tmp_path

    app = tmp_path / "app"
    app.mkdir()
    requirements = app / "requirements.txt"
    original = "Flask==3.1.3\n"
    requirements.write_text(original, encoding="utf-8")

    apply_state("vulnerable")

    assert (app / "lab_marker.py").exists()
    assert "eval(" in (app / "lab_insecure.py").read_text(
        encoding="utf-8"
    )
    assert "requests==2.20.0" in requirements.read_text(
        encoding="utf-8"
    )

    apply_state("secure")

    assert not (app / "lab_marker.py").exists()
    assert not (app / "lab_insecure.py").exists()
    assert requirements.read_text(encoding="utf-8") == original


def test_demo_states_are_independent(tmp_path):
    namespace = runpy.run_path("scripts/demo_state.py")
    apply_state = namespace["apply_state"]
    apply_state.__globals__["ROOT"] = tmp_path

    app = tmp_path / "app"
    app.mkdir()
    requirements = app / "requirements.txt"
    requirements.write_text("Flask==3.1.3\n", encoding="utf-8")

    for state in ("secret", "sast", "dependency"):
        apply_state(state)

        assert (app / "lab_marker.py").exists() == (state == "secret")
        assert (app / "lab_insecure.py").exists() == (state == "sast")
        assert (
            "requests==2.20.0"
            in requirements.read_text(encoding="utf-8")
        ) == (state == "dependency")
