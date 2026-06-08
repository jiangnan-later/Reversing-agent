import zipfile

from reverse_agent.analyzers.apk import APKAnalyzer


ANDROID_NS = "http://schemas.android.com/apk/res/android"


def build_text_manifest():
    return f'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="{ANDROID_NS}"
    package="com.example.demo"
    android:versionCode="42"
    android:versionName="1.2.3">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true" />
        <service android:name=".SyncService" android:exported="false" />
        <receiver android:name=".BootReceiver" android:exported="true" android:permission="com.example.PRIVATE" />
        <provider android:name=".DataProvider" android:exported="false" />
    </application>
</manifest>'''.encode()


def build_apk(path, manifest=None):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest if manifest is not None else build_text_manifest())
        zf.writestr("classes.dex", b"dex\n035\0")
        zf.writestr("classes2.dex", b"dex\n035\0")
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF")
        zf.writestr("assets/config.json", b"{}")
        zf.writestr("res/layout/activity_main.xml", b"<LinearLayout/>")
        zf.writestr("META-INF/CERT.RSA", b"cert")


def test_apk_analyzer_extracts_container_inventory(tmp_path):
    apk = tmp_path / "app.apk"
    build_apk(apk)

    analysis = APKAnalyzer().analyze(apk.read_bytes())

    assert analysis.dex_files == ["classes.dex", "classes2.dex"]
    assert analysis.native_libraries == ["lib/arm64-v8a/libdemo.so"]
    assert analysis.asset_files == ["assets/config.json"]
    assert analysis.resource_files == ["res/layout/activity_main.xml"]
    assert analysis.signature_files == ["META-INF/CERT.RSA"]


def test_apk_analyzer_parses_text_manifest_metadata(tmp_path):
    apk = tmp_path / "app.apk"
    build_apk(apk)

    analysis = APKAnalyzer().analyze(apk.read_bytes())

    assert analysis.package == "com.example.demo"
    assert analysis.version_code == "42"
    assert analysis.version_name == "1.2.3"
    assert analysis.min_sdk == "23"
    assert analysis.target_sdk == "35"
    assert analysis.permissions == ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"]
    assert analysis.debuggable is True
    assert analysis.allow_backup is True
    assert analysis.uses_cleartext_traffic is True
    assert analysis.network_security_config == "@xml/network_security_config"
    components = {(c.type, c.name): c for c in analysis.components}
    assert components[("activity", ".MainActivity")].exported is True
    assert components[("service", ".SyncService")].exported is False
    assert components[("receiver", ".BootReceiver")].permission == "com.example.PRIVATE"
    assert components[("provider", ".DataProvider")].exported is False


def test_binary_manifest_degrades_with_warning(tmp_path):
    apk = tmp_path / "binary.apk"
    build_apk(apk, manifest=b"\x03\x00\x08\x00not-text-xml")

    analysis = APKAnalyzer().analyze(apk.read_bytes())

    assert analysis.binary_manifest is True
    assert any("binary AndroidManifest.xml" in warning for warning in analysis.warnings)
