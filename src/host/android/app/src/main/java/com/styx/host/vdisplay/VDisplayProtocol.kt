package com.styx.host.vdisplay

import android.os.IBinder
import android.view.KeyEvent

/** Wire constants and strict input validation rules for the Tier 2 UID-2000 virtual display helper. */
object VDisplayProtocol {
    const val INTERFACE_DESCRIPTOR = "com.styx.host.vdisplay.IVDisplayHelper"
    const val PROVIDER_AUTHORITY = "com.styx.host.vdisplay.binder"
    const val METHOD_REGISTER_BINDER = "register_binder"
    const val METHOD_PROBE_ADB_WIFI = "probe_adb_wifi_settings"
    const val METHOD_SELF_HEAL_STATUS = "adb_self_heal_status"
    const val METHOD_TRIGGER_SELF_HEAL = "trigger_vdisplay_self_heal"
    const val METHOD_PAIR_ADB_CODE = "pair_adb_code"
    const val EXTRA_BINDER = "binder"
    const val EXTRA_APP_TOKEN = "app_token"
    const val EXTRA_VERSION = "version"
    const val PROTOCOL_VERSION = "1"
    const val TX_CALL = IBinder.FIRST_CALL_TRANSACTION
    const val TX_ATTACH_SURFACE = IBinder.FIRST_CALL_TRANSACTION + 1
    const val TX_INJECT_MOTION = IBinder.FIRST_CALL_TRANSACTION + 2
    const val MAX_MANAGED_DISPLAYS = 4

    val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")
    val ACTIVITY_NAME_REGEX = Regex("^[a-zA-Z0-9_.$/]+$")
    val DISPLAY_NAME_REGEX = Regex("^[a-zA-Z0-9._-]{1,48}$")

    val ALLOWED_NAV_KEYCODES = setOf(
        KeyEvent.KEYCODE_HOME,
        KeyEvent.KEYCODE_BACK,
        KeyEvent.KEYCODE_APP_SWITCH,
        KeyEvent.KEYCODE_DEL,
        KeyEvent.KEYCODE_ENTER,
        KeyEvent.KEYCODE_TAB,
        KeyEvent.KEYCODE_SPACE,
        KeyEvent.KEYCODE_ESCAPE,
    )
}
