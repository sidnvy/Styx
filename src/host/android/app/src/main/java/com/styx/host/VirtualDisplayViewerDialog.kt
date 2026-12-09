package com.styx.host

import android.app.Activity
import android.app.Dialog
import android.graphics.Color
import android.os.Bundle
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager

/** Thin modal wrapper around VirtualDisplayCanvasView for legacy/standalone callers. */
class VirtualDisplayViewerDialog(
    activity: Activity,
    val displayId: Int,
    private val initialTitle: String,
    private val initialWidth: Int,
    private val initialHeight: Int,
) : Dialog(activity, android.R.style.Theme_DeviceDefault_NoActionBar) {

    private lateinit var canvasView: VirtualDisplayCanvasView
    private val stateListener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        if (::canvasView.isInitialized) canvasView.renderRuntimeState(snap)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
        val ui = UiTheme(context)
        canvasView = VirtualDisplayCanvasView(context, ui).apply {
            configureBackAction("Close") { dismiss() }
            setOnResolvedListener { dismiss() }
            setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(bars.left + ui.dp(14), bars.top + ui.dp(10), bars.right + ui.dp(14), bars.bottom + ui.dp(12))
                insets
            }
            bindDisplay(displayId, initialTitle, initialWidth, initialHeight)
        }
        setContentView(canvasView)
    }

    override fun onStart() {
        super.onStart()
        HostRuntimeState.addListener(notifyImmediately = true, stateListener)
        canvasView.setActive(true)
    }

    override fun onStop() {
        canvasView.setActive(false)
        HostRuntimeState.removeListener(stateListener)
        super.onStop()
    }

    override fun dismiss() {
        if (::canvasView.isInitialized) canvasView.release()
        super.dismiss()
    }
}
