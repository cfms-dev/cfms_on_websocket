from pathlib import Path

import msgspec
import pytest
import tomlkit
from tomlkit import TOMLDocument

from include.config.settings import GlobalConfig

_SAMPLE_PATH = Path(__file__).resolve().parents[2] / "src" / "config.toml.sample"


@pytest.fixture
def bootstrap_config(tmp_path: Path) -> tuple[GlobalConfig, Path, TOMLDocument]:
    config_path = tmp_path / "config.toml"
    document = tomlkit.parse(_SAMPLE_PATH.read_text(encoding="utf-8"))
    config_path.write_text(tomlkit.dumps(document), encoding="utf-8")
    config = object.__new__(GlobalConfig)
    config._initialized = False
    return config, config_path, document


pytestmark = pytest.mark.component


def test_bootstrap_loading_does_not_generate_or_write_secrets(bootstrap_config):
    config, config_path, _document = bootstrap_config
    original = config_path.read_bytes()

    config.__init__(str(config_path))

    assert config_path.read_bytes() == original
    assert config["server"]["secret_key"] == ""
    assert config["security"]["pepper"] == ""
    assert not (config_path.parent / "app.db").exists()


def test_unused_legacy_options_are_silently_ignored_when_loading(
    bootstrap_config,
):
    config, config_path, document = bootstrap_config
    document["server"]["name"] = "Legacy Server"
    document["extensions"]["brute_force_lockdown"] = {"failure_threshold": 12}
    config_path.write_text(tomlkit.dumps(document), encoding="utf-8")

    config.__init__(str(config_path))
    config.initialize_secrets()

    stored = tomlkit.parse(config_path.read_text(encoding="utf-8"))
    assert config["server"]["name"] == "Legacy Server"
    assert "brute_force_lockdown" in config["extensions"]
    assert stored["server"]["name"] == "Legacy Server"
    assert stored["extensions"]["brute_force_lockdown"] == {"failure_threshold": 12}


def test_explicit_secret_initialization_updates_loaded_bootstrap(bootstrap_config):
    config, config_path, _document = bootstrap_config
    config.__init__(str(config_path))

    config.initialize_secrets()

    stored = tomlkit.parse(config_path.read_text(encoding="utf-8"))
    assert len(stored["server"]["secret_key"]) == 64
    assert len(stored["security"]["pepper"]) == 64
    assert config["server"]["secret_key"] == stored["server"]["secret_key"]
    assert config["security"]["pepper"] == stored["security"]["pepper"]


def test_missing_initialization_marker_does_not_rotate_existing_secrets(
    bootstrap_config,
):
    config, config_path, document = bootstrap_config
    document["server"]["secret_key"] = "existing-server-secret"
    document["security"]["pepper"] = "existing-security-pepper"
    config_path.write_text(tomlkit.dumps(document), encoding="utf-8")
    original = config_path.read_bytes()
    config.__init__(str(config_path))

    config.initialize_secrets()

    assert config_path.read_bytes() == original
    assert config["server"]["secret_key"] == "existing-server-secret"
    assert config["security"]["pepper"] == "existing-security-pepper"


def test_global_config_unwraps_loaded_values_to_plain_python_types(bootstrap_config):
    config, config_path, _document = bootstrap_config
    config.__init__(str(config_path))

    assert type(config["debug"]) is bool
    assert type(config["server"]) is dict
    assert type(config["server"]["host"]) is str
    assert type(config["server"]["port"]) is int
    assert type(config["server"]["ssl_reload_debounce_seconds"]) is float
    assert type(config["server"]["trusted_proxy_networks"]) is list
    assert all(type(item) is str for item in config["server"]["trusted_proxy_networks"])
    assert msgspec.json.decode(msgspec.json.encode(dict(config))) == dict(config)
