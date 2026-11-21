package com.alumiialabs.umbra

import android.Manifest
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.WindowManager
import android.view.contentcapture.ContentCaptureManager
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.ComposeView
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    /** IMP-055: the task snapshot of the platform holds this view. */
    private lateinit var cover: View

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Appearances.start(this)
        UiText.start(this)
        // NTF-052: a network change draws a new phase of the Private clock.
        Modes.watchNetwork(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // With no permission the app shows no alert, and it takes each
            // record all the same.
            registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
                .launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        val content = ComposeView(this).apply { setContent { NoPersonalizedLearning { UmbraApp() } } }
        // The cover is a platform view and no composable, because the
        // platform takes the snapshot before a recomposition can run.
        cover = View(this).apply { visibility = View.GONE }
        paintWindow(Appearances.isDark)
        lifecycleScope.launch { snapshotFlow { Appearances.isDark }.collect(::paintWindow) }
        lifecycleScope.launch {
            snapshotFlow { Core.restoreNote != null || Core.joinNote != null || Core.joinCode != null }
                .collect(::holdScreen)
        }
        lifecycleScope.launch { snapshotFlow { Core.locksForIdle }.collect { showCover() } }
        secureWindow()
        lifecycleScope.launch { snapshotFlow { Core.blocksScreen }.collect { secureWindow() } }

        val root = FrameLayout(this)
        // No autofill service reads a view of the app. A service that sees
        // the passphrase field offers to keep the passphrase in an account
        // outside the device. No content capture service reads message text.
        root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            root.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        } else {
            // IMP-057: Android 10 has no such flag on a view.
            getSystemService(ContentCaptureManager::class.java)?.setContentCaptureEnabled(false)
        }
        root.addView(content, MATCH_PARENT, MATCH_PARENT)
        root.addView(cover, MATCH_PARENT, MATCH_PARENT)
        setContentView(root)

        if (savedInstanceState == null) takeInvitation(intent)
    }

    // A choice in a sheet changes the look while the sheet holds the focus,
    // and the bars then keep the look of the sheet. The window paints them
    // again when it takes the focus back.
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) paintWindow(Appearances.isDark)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        Appearances.follow(newConfig)
    }

    /**
     * The bars take icons that show on the ground of the app, and the window
     * and the cover take that ground, in the light and in the dark look.
     */
    private fun paintWindow(isDark: Boolean) {
        val clear = Color.TRANSPARENT
        val style = if (isDark) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
        enableEdgeToEdge(style, style)

        val ground = Palette.Surface.toArgb()
        window.setBackgroundDrawable(ColorDrawable(ground))
        cover.setBackgroundColor(ground)
    }

    /**
     * A restore or a link waits minutes for the network. Its last step needs
     * the key of the keystore, which works on an unlocked device alone
     * (Part 14 §14.6.4), thus the screen stays on for the wait.
     */
    private fun holdScreen(isWaiting: Boolean) {
        if (isWaiting) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeInvitation(intent)
    }

    /**
     * An invitation link from a tap or from a share goes to the view of the
     * link. That view opens it only at a tap of the user. Each app of the
     * device can send this intent, thus the link alone starts no lookup and
     * no request.
     */
    private fun takeInvitation(intent: Intent?) {
        // Each app can send this intent, and a crafted extra throws at the
        // read. A styled text is a CharSequence and no String.
        val text = try {
            when (intent?.action) {
                Intent.ACTION_VIEW -> intent.dataString
                Intent.ACTION_SEND -> intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
                else -> null
            }
        } catch (fault: RuntimeException) {
            null
        } ?: return
        if (text.length > LINK_TEXT_MAX) return

        val link = INVITATION_LINK.find(text)?.value
            ?: REUSABLE_LINK.find(text)?.value
            ?: PROFILE_LINK.find(text)?.takeIf { isHandleName(it.groupValues[1]) }?.value
        link?.let { Core.linkedInvitation = it }
    }

    companion object {
        /** Whether a web link is an invitation link of this app (Part 4 §4.3). */
        fun isInvitation(url: String) = INVITATION_LINK.matches(url)

        private val INVITATION_LINK = Regex("""https://[A-Za-z0-9.-]+/i#[A-Za-z0-9_-]+""")

        // Part 4 §4.3.2: the address in the Crockford alphabet.
        private val REUSABLE_LINK = Regex("""umbra://p/[0-9A-Za-z]{32}""")

        // Part 9 §9.3.1 and `DIS-179`: the name, a discriminator of 2 to 9
        // digits, then the fragment of the profile.
        private val PROFILE_LINK = Regex("""umbra://h/([^\s#%/?@]{1,32})(?:%23|#)[0-9]{2,9}#[0-9A-Za-z]{26}""")

        /** The longest text of an intent that the app reads for a link. */
        private const val LINK_TEXT_MAX = 4_096

        /**
         * Whether the `name` part of a handle from outside the app can show
         * in a view. The name holds at most 32 bytes (`DIS-090`), and letters,
         * digits, marks, and punctuation alone. A control character, a format
         * character such as a change of the text direction, and a code point
         * with no letter never show. The core applies the whole profile of
         * `DIS-088` at the lookup.
         */
        private fun isHandleName(name: String): Boolean {
            if (name.toByteArray(Charsets.UTF_8).size > 32) return false

            return name.codePoints().allMatch { point ->
                when (Character.getType(point).toByte()) {
                    Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.PRIVATE_USE,
                    Character.UNASSIGNED, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                    Character.SPACE_SEPARATOR,
                    -> false
                    else -> true
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        Core.touched()
    }

    override fun onStart() {
        super.onStart()
        // The platform can freeze the process, and the tick of the
        // auto-lock then does not run. The idle time is thus checked here,
        // before the cover goes.
        Core.lockIfIdle(this)
        Core.visible(this, true)
    }

    override fun onStop() {
        Core.visible(this, false)
        super.onStop()
    }

    /** Whether the activity is between `onResume` and `onPause`. */
    private var isInFront = false

    /** The cover hides the content of each view that is not in front, and of a client that locks. */
    private fun showCover() {
        cover.visibility = if (isInFront && !Core.locksForIdle) View.GONE else View.VISIBLE
    }

    /**
     * IMP-202: with the screen block on, the platform takes no screenshot
     * and no recording of the window, and its assistant reads no content.
     *
     * IMP-055: before API 33 the platform can take the task snapshot
     * before the cover draws, thus the window is also secure while it is
     * not in front.
     */
    fun secureWindow() {
        val isBehind = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && !isInFront
        if (Core.blocksScreen || isBehind) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    override fun onPause() {
        isInFront = false
        showCover()
        secureWindow()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        isInFront = true
        secureWindow()
        showCover()
        Core.resumed()
        Battery.read(this)
    }
}
