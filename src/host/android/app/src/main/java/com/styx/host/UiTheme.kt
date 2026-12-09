package com.styx.host

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

class UiTheme(private val context: Context) {
    val darkMode: Boolean =
        (context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES

    val bgColor = Color.parseColor(if (darkMode) "#0F1115" else "#F5F6F8")
    val cardBg = Color.parseColor(if (darkMode) "#181B22" else "#FFFFFF")
    val subCardBg = Color.parseColor(if (darkMode) "#12151B" else "#F9FAFB")
    val cardBorder = Color.parseColor(if (darkMode) "#272C36" else "#E5E7EB")
    val inputBg = Color.parseColor(if (darkMode) "#11141A" else "#F9FAFB")
    val textPrimary = Color.parseColor(if (darkMode) "#F3F4F6" else "#111827")
    val textSecondary = Color.parseColor(if (darkMode) "#9CA3AF" else "#6B7280")
    val accentBg = Color.parseColor(if (darkMode) "#F3F4F6" else "#111827")
    val accentText = Color.parseColor(if (darkMode) "#0F1115" else "#FFFFFF")
    val greenBg = Color.parseColor(if (darkMode) "#132A1E" else "#DCFCE7")
    val greenText = Color.parseColor(if (darkMode) "#4ADE80" else "#166534")
    val amberBg = Color.parseColor(if (darkMode) "#2C2211" else "#FEF3C7")
    val amberText = Color.parseColor(if (darkMode) "#FBBF24" else "#92400E")
    val amberBorder = Color.parseColor(if (darkMode) "#92400E" else "#F59E0B")
    val redBg = Color.parseColor(if (darkMode) "#2E1619" else "#FEE2E2")
    val redText = Color.parseColor(if (darkMode) "#F87171" else "#991B1B")
    val neutralBg = Color.parseColor(if (darkMode) "#232731" else "#E5E7EB")
    val neutralText = Color.parseColor(if (darkMode) "#9CA3AF" else "#4B5563")

    fun dp(value: Int): Int = (value * context.resources.displayMetrics.density).toInt()

    fun roundedRect(fill: Int, stroke: Int, radiusPx: Int) = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx.toFloat()
        setColor(fill)
        if (stroke != 0) setStroke(dp(1), stroke)
    }

    fun marginParams(top: Int = 0, bottom: Int = 0) =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(top)
            bottomMargin = dp(bottom)
        }

    fun cardContainer(fill: Int = cardBg, border: Int = cardBorder) = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        background = roundedRect(fill, border, dp(16))
        setPadding(dp(18), dp(16), dp(18), dp(16))
    }

    fun sectionTitle(title: String) = TextView(context).apply {
        text = title
        textSize = 15.5f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(textPrimary)
    }

    fun fieldLabel(label: String) = TextView(context).apply {
        text = label
        textSize = 12f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(textSecondary)
    }

    fun styledInput(hintText: String, value: String, type: Int) = EditText(context).apply {
        hint = hintText
        setHintTextColor(textSecondary)
        setTextColor(textPrimary)
        textSize = 15f
        inputType = type
        setSingleLine(true)
        setText(value)
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        background = roundedRect(inputBg, cardBorder, dp(10))
        setPadding(dp(14), dp(11), dp(14), dp(11))
    }

    fun primaryButton(label: String, bg: Int = accentBg, fg: Int = accentText, onClick: () -> Unit) = Button(context).apply {
        text = label
        isAllCaps = false
        textSize = 14.5f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(fg)
        background = roundedRect(bg, 0, dp(12))
        stateListAnimator = null
        setOnClickListener { onClick() }
    }

    fun outlineButton(label: String, fg: Int = textPrimary, onClick: () -> Unit) = Button(context).apply {
        text = label
        isAllCaps = false
        textSize = 14f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(fg)
        background = roundedRect(Color.TRANSPARENT, cardBorder, dp(12))
        stateListAnimator = null
        setOnClickListener { onClick() }
    }

    fun compactChipButton(label: String, bg: Int = Color.TRANSPARENT, border: Int = cardBorder, fg: Int = textPrimary, onClick: () -> Unit) =
        Button(context).apply {
            text = label
            isAllCaps = false
            textSize = 12.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(fg)
            background = roundedRect(bg, border, dp(999))
            stateListAnimator = null
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            setPadding(dp(13), dp(6), dp(13), dp(6))
            setOnClickListener { onClick() }
        }

    fun pill(label: String, bg: Int, fg: Int) = TextView(context).apply {
        text = label
        textSize = 11.5f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(fg)
        background = roundedRect(bg, 0, dp(999))
        setPadding(dp(11), dp(4), dp(11), dp(4))
    }

    fun applyPill(view: TextView, label: String, bg: Int, fg: Int) {
        view.text = label
        view.setTextColor(fg)
        view.background = roundedRect(bg, 0, dp(999))
    }

    fun divider() = View(context).apply { setBackgroundColor(cardBorder) }

    fun dividerParams(marginV: Int = 11) =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)).apply {
            topMargin = dp(marginV)
            bottomMargin = dp(marginV)
        }

    fun infoRow(label: String, value: String, monospace: Boolean = false, onValueTap: (() -> Unit)? = null): Pair<LinearLayout, TextView> {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(TextView(context).apply {
            text = label
            textSize = 13.5f
            setTextColor(textSecondary)
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            marginEnd = dp(12)
        })
        val valView = TextView(context).apply {
            text = value
            textSize = if (monospace) 12f else 13.5f
            typeface = if (monospace) Typeface.MONOSPACE else Typeface.DEFAULT
            setTextColor(textPrimary)
            gravity = Gravity.END
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.MIDDLE
            if (onValueTap != null) {
                setOnClickListener { onValueTap() }
            } else {
                setTextIsSelectable(true)
            }
        }
        row.addView(valView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        return row to valView
    }
}
