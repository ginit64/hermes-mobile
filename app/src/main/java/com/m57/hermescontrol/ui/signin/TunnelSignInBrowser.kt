package com.m57.hermescontrol.ui.signin

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.net.toUri
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import com.m57.hermescontrol.data.tunnel.tunnelOriginOf
import com.m57.hermescontrol.data.tunnel.tunnelRequiredFor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.lang.ref.WeakReference
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** The device's WebView cannot apply the proxy override needed for tunnel sign-in. */
class SignInBrowserUnsupportedException : IllegalStateException()

/**
 * Opens the dashboard's sign-in URL. Origins that require a tunnel use the
 * in-app browser so its WebView can be routed through [SignInProxy]; every
 * other origin keeps the system Custom Tab.
 */
fun openSignInUrl(
    context: Context,
    url: String,
    onUserClosed: () -> Unit,
) {
    val origin = tunnelOriginOf(url)
    if (origin != null && tunnelRequiredFor(origin)) {
        TunnelSignInBrowser.open(context, url, onUserClosed)
    } else {
        CustomTabsIntent.Builder().build().launchUrl(context, url.toUri())
    }
}

/** Immutable view of the active in-app sign-in session. */
internal class TunnelSignInSession(
    val url: String,
    val username: String,
    val password: String,
    val realm: String,
    val ready: StateFlow<Boolean>,
)

/**
 * Process-wide owner of the single in-app sign-in browser. The proxy override
 * is installed and confirmed before the WebView loads the authorize URL, and
 * [closeAll] finishes the activity, clears the override and stops the proxy.
 */
internal object TunnelSignInBrowser {
    private const val MAIN_THREAD_TIMEOUT_SECONDS = 10L

    private val lock = Any()
    private var session: SignInSession? = null
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private val mainExecutor: Executor by lazy {
        Executor { command -> mainHandler.post(command) }
    }

    @Suppress("TooGenericExceptionCaught")
    fun open(
        context: Context,
        url: String,
        onUserClosed: () -> Unit,
    ) {
        closeAll()
        val proxy = SignInProxy()
        val newSession = SignInSession(proxy = proxy, url = url, onUserClosed = onUserClosed)
        synchronized(lock) { session = newSession }
        try {
            runOnMainSync {
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                    throw SignInBrowserUnsupportedException()
                }
                val config =
                    ProxyConfig
                        .Builder()
                        .addProxyRule("127.0.0.1:${proxy.port}")
                        .build()

                // Guarded by the PROXY_OVERRIDE check above; lint only recognises an enclosing if.
                @SuppressLint("RequiresFeature")
                val controller = ProxyController.getInstance()
                controller.setProxyOverride(
                    config,
                    mainExecutor,
                    Runnable {
                        if (synchronized(lock) { session === newSession }) {
                            newSession.ready.value = true
                        }
                    },
                )
                newSession.overrideInstalled = true
                val intent = Intent(context, TunnelSignInActivity::class.java)
                if (context !is Activity) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(intent)
            }
        } catch (e: Exception) {
            synchronized(lock) {
                if (session === newSession) session = null
            }
            cleanup(newSession)
            throw e
        }
    }

    fun closeAll() {
        val current =
            synchronized(lock) {
                val active = session
                session = null
                active
            } ?: return
        cleanup(current)
    }

    /** Attaches [activity] to the active session and returns what it needs to load. */
    fun attach(activity: TunnelSignInActivity): TunnelSignInSession? {
        val current = synchronized(lock) { session } ?: return null
        current.activity = WeakReference(activity)
        return TunnelSignInSession(
            url = current.url,
            username = current.proxy.username,
            password = current.proxy.password,
            realm = current.proxy.realm,
            ready = current.ready,
        )
    }

    /** The user closed the activity (close button, back at the first page, or system finish). */
    fun userClosed(activity: TunnelSignInActivity) {
        val current =
            synchronized(lock) {
                val active = session
                if (active != null && active.activity?.get() === activity) {
                    session = null
                    active
                } else {
                    null
                }
            }
        if (current == null) {
            if (!activity.isFinishing) activity.finish()
            return
        }
        try {
            if (current.userClosedNotified.compareAndSet(false, true)) {
                current.onUserClosed()
            }
        } finally {
            cleanup(current)
        }
    }

    fun onActivityDestroyed(
        activity: TunnelSignInActivity,
        isFinishing: Boolean,
    ) {
        val current = synchronized(lock) { session } ?: return
        if (current.activity?.get() !== activity) return
        if (isFinishing) {
            userClosed(activity)
        } else {
            current.activity = null
        }
    }

    private fun cleanup(session: SignInSession) {
        if (!session.cleaned.compareAndSet(false, true)) return
        runOnMainSync {
            session.activity?.get()?.let { activity ->
                if (!activity.isFinishing) activity.finish()
            }
            session.activity = null
            if (session.overrideInstalled && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                session.overrideInstalled = false
                runCatching {
                    ProxyController.getInstance().clearProxyOverride(mainExecutor, Runnable {})
                }
            }
        }
        session.proxy.close()
    }

    @Suppress("TooGenericExceptionCaught")
    private fun runOnMainSync(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
            return
        }
        val error = AtomicReference<Throwable?>()
        val latch = CountDownLatch(1)
        mainHandler.post {
            try {
                block()
            } catch (t: Throwable) {
                error.set(t)
            } finally {
                latch.countDown()
            }
        }
        if (!awaitMainThread(latch)) throw IllegalStateException("Timed out waiting for the main thread")
        error.get()?.let { throw it }
    }

    private fun awaitMainThread(latch: CountDownLatch): Boolean =
        try {
            latch.await(MAIN_THREAD_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IllegalStateException("Interrupted waiting for the main thread")
        }

    private class SignInSession(
        val proxy: SignInProxy,
        val url: String,
        val onUserClosed: () -> Unit,
    ) {
        val ready = MutableStateFlow(false)
        val userClosedNotified = AtomicBoolean(false)
        val cleaned = AtomicBoolean(false)

        @Volatile var overrideInstalled: Boolean = false

        @Volatile var activity: WeakReference<TunnelSignInActivity>? = null
    }
}
