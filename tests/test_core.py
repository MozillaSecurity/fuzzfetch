# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this file,
# You can obtain one at http://mozilla.org/MPL/2.0/.
"""Fuzzfetch tests"""

import pytest  # pylint: disable=import-error
from freezegun import freeze_time  # pylint: disable=import-error

from fuzzfetch.core import TOOLCHAIN_NS, Fetcher
from fuzzfetch.errors import FetcherException
from fuzzfetch.models import BuildFlags, BuildTask, Platform, Product


@pytest.mark.vcr()
@pytest.mark.usefixtures("fetcher_mock_resolve_targets")
def test_extract_build_linux(tmp_path, mocker):
    """Test linux build layout"""

    def fake_extract_tar(_self, _url, path):
        (path / "firefox").touch()

    mocker.patch("fuzzfetch.core.Fetcher.extract_tar", new=fake_extract_tar)

    flags = BuildFlags(debug=True, fuzzing=True)
    platform = Platform("Linux", "x86_64")
    task = next(
        BuildTask.iterall("latest", "central", flags, Product("firefox"), platform)
    )
    fetcher = Fetcher("central", task, flags, ["firefox"], platform)
    fetcher.extract_build(tmp_path)
    assert set(tmp_path.glob("**/*")) == {
        tmp_path / "taskcluster-build-task",
        tmp_path / "firefox",
        tmp_path / "firefox.fuzzmanagerconf",
    }


@pytest.mark.vcr()
@pytest.mark.usefixtures("fetcher_mock_resolve_targets")
def test_extract_build_macos(tmp_path, mocker):
    """Test macOS build layout"""

    def fake_extract_dmg(_self, path):
        ff_path = path / "Fake.app" / "Contents" / "MacOS"
        ff_path.mkdir(parents=True)
        (ff_path / "firefox").touch()

    # pylint: disable=unused-argument
    def fake_extract_zip(_self, url, path):
        pass

    mocker.patch("fuzzfetch.core.Fetcher.extract_dmg", fake_extract_dmg)
    mocker.patch("fuzzfetch.core.Fetcher.extract_zip", fake_extract_zip)

    flags = BuildFlags(debug=True, fuzzing=True)
    platform = Platform("Darwin", "x86_64")
    task = next(
        BuildTask.iterall("latest", "central", flags, Product("firefox"), platform)
    )
    fetcher = Fetcher("central", task, flags, ["firefox"], platform)
    fetcher.extract_build(tmp_path)
    assert set(tmp_path.glob("**/*")) == {
        tmp_path / "taskcluster-build-task",
        tmp_path / "Fake.app",
        tmp_path / "Fake.app" / "Contents",
        tmp_path / "Fake.app" / "Contents" / "MacOS",
        tmp_path / "Fake.app" / "Contents" / "MacOS" / "firefox",
        tmp_path / "Fake.app" / "Contents" / "MacOS" / "firefox.fuzzmanagerconf",
        tmp_path / "Fake.app" / "Contents" / "MacOS" / "symbols",
    }


@freeze_time("2025-11-07")
@pytest.mark.vcr()
@pytest.mark.parametrize(
    "branch, product, expected",
    [
        ("central", "firefox", "m-c-20251107164336-opt"),
        ("try", "firefox", "try-20251107165543-opt"),
        ("autoland", "firefox", "autoland-20251107165513-opt"),
        ("esr140", "firefox", "m-esr140-20251106203603-opt"),
        ("beta", "firefox", "m-b-20251107021527-opt"),
        ("release", "firefox", "m-r-20251106194447-opt"),
        ("central", "thunderbird", "c-c-20251106232556-opt"),
        ("try", "thunderbird", "try-c-c-20251107030132-opt"),
        ("esr140", "thunderbird", "c-esr140-20251107133303-opt"),
        ("beta", "thunderbird", "c-b-20251103170853-opt"),
        ("release", "thunderbird", "c-r-20251106212021-opt"),
    ],
)
def test_auto_name(branch, mocker, product, expected):
    """Test automatic output directory name"""
    mocker.patch("fuzzfetch.models.plat_system", lambda: "Linux")
    mocker.patch("fuzzfetch.models.plat_machine", lambda: "AMD64")
    platform = Platform("Linux", "x86_64")
    fetch = Fetcher(branch, "latest", BuildFlags(), [], platform, product=product)
    assert fetch.get_auto_name() == expected


def _offline_fetcher(mocker, targets, platform):
    """Create a Fetcher that doesn't require network access"""
    mocker.patch("fuzzfetch.core.Fetcher.resolve_targets")
    mocker.patch(
        "fuzzfetch.core.Fetcher.build_info",
        new_callable=mocker.PropertyMock,
        return_value={"buildid": "20251107000000", "moz_source_stamp": "a" * 40},
    )
    mocker.patch(
        "fuzzfetch.core.Fetcher.moz_info",
        new_callable=mocker.PropertyMock,
        return_value={"crashreporter": False, "topsrcdir": "/src"},
    )
    task = BuildTask(
        "https://index/task/fake",
        "https://queue",
        {"taskId": "buildTaskId", "rank": 0},
    )
    return Fetcher("central", task, BuildFlags(), targets, platform)


def test_llvm_symbolizer_url(mocker, requests_mock):
    """Test the latest llvm-symbolizer toolchain is selected"""
    # pylint: disable=protected-access
    index = BuildTask.TASKCLUSTER_API % ("index",)
    ns_url = f"{index}/namespaces/{TOOLCHAIN_NS}"

    def _names(*names):
        return [{"name": name} for name in names]

    requests_mock.post(
        ns_url,
        [
            {
                "json": {
                    "namespaces": _names(
                        "linux64-clang-23",
                        "linux64-llvm-symbolizer-16",
                        "linux64-llvm-symbolizer-23",
                    ),
                    "continuationToken": "page2",
                }
            },
            {
                "json": {
                    "namespaces": _names(
                        "linux32-llvm-symbolizer-99",
                        "linux64-llvm-symbolizer-21",
                        "linux64-llvm-symbolizer-99-foo",
                    ),
                }
            },
        ],
    )
    latest = requests_mock.get(
        f"{index}/task/{TOOLCHAIN_NS}.linux64-llvm-symbolizer-23.latest",
        json={"taskId": "symTaskId"},
    )
    fetcher = _offline_fetcher(mocker, ["llvm-symbolizer"], Platform("Linux", "x86_64"))
    assert fetcher._llvm_symbolizer_url == (
        "https://queue/task/symTaskId/artifacts/public/build/llvm-symbolizer.tar.zst"
    )
    # second page requested using continuationToken
    assert requests_mock.request_history[1].json() == {"continuationToken": "page2"}
    assert latest.call_count == 1
    # memoized
    assert fetcher._llvm_symbolizer_url.endswith("llvm-symbolizer.tar.zst")
    assert latest.call_count == 1


def test_llvm_symbolizer_unsupported_platform(mocker):
    """Test llvm-symbolizer on a platform without a toolchain"""
    # pylint: disable=protected-access
    fetcher = _offline_fetcher(mocker, ["llvm-symbolizer"], Platform("Linux", "arm64"))
    with pytest.raises(FetcherException, match="not available for Linux/arm64"):
        _ = fetcher._llvm_symbolizer_url


def test_llvm_symbolizer_resolve_targets(mocker):
    """Test llvm-symbolizer is resolved and not treated as a test archive"""
    fetcher = _offline_fetcher(mocker, ["llvm-symbolizer"], Platform("Linux", "x86_64"))
    mocker.stopall()
    mocker.patch(
        "fuzzfetch.core.Fetcher._llvm_symbolizer_url",
        new_callable=mocker.PropertyMock,
        return_value="https://queue/sym.tar.zst",
    )
    resolve = mocker.patch("fuzzfetch.core.resolve_url")
    fetcher.resolve_targets(["llvm-symbolizer"])
    resolve.assert_called_once_with("https://queue/sym.tar.zst")


@pytest.mark.parametrize(
    "targets, system, expected",
    [
        (["firefox", "llvm-symbolizer"], "Linux", ("llvm-symbolizer",)),
        (["js", "llvm-symbolizer"], "Linux", ("dist", "bin", "llvm-symbolizer")),
        (["llvm-symbolizer"], "Linux", ("llvm-symbolizer",)),
        (
            ["firefox", "llvm-symbolizer"],
            "Darwin",
            ("Fake.app", "Contents", "MacOS", "llvm-symbolizer"),
        ),
    ],
)
def test_extract_llvm_symbolizer(tmp_path, mocker, targets, system, expected):
    """Test llvm-symbolizer is placed next to the executable"""

    def fake_extract_tar(_self, url, path):
        if url.endswith("sym.tar.zst"):
            (path / "llvm-symbolizer" / "bin").mkdir(parents=True)
            (path / "llvm-symbolizer" / "bin" / "llvm-symbolizer").write_text("new")
        else:
            (path / "firefox").touch()
            # sanitizer builds ship their own llvm-symbolizer, it is replaced
            (path / "llvm-symbolizer").write_text("old")

    def fake_extract_zip(_self, _url, path):
        path.mkdir(parents=True, exist_ok=True)
        (path / "js").touch()

    def fake_extract_dmg(_self, path):
        ff_path = path / "Fake.app" / "Contents" / "MacOS"
        ff_path.mkdir(parents=True)
        (ff_path / "firefox").touch()

    mocker.patch("fuzzfetch.core.Fetcher.extract_tar", new=fake_extract_tar)
    mocker.patch("fuzzfetch.core.Fetcher.extract_zip", new=fake_extract_zip)
    mocker.patch("fuzzfetch.core.Fetcher.extract_dmg", new=fake_extract_dmg)
    mocker.patch("fuzzfetch.core.Fetcher._artifact_base", "public/build/target")
    mocker.patch(
        "fuzzfetch.core.Fetcher._llvm_symbolizer_url",
        new_callable=mocker.PropertyMock,
        return_value="https://queue/sym.tar.zst",
    )
    fetcher = _offline_fetcher(mocker, targets, Platform(system, "x86_64"))
    fetcher.extract_build(tmp_path)
    assert tmp_path.joinpath(*expected).read_text() == "new"
    # nothing left over from the archive layout
    assert not (tmp_path / "bin").exists()
    assert len(list(tmp_path.glob("**/llvm-symbolizer"))) == 1
