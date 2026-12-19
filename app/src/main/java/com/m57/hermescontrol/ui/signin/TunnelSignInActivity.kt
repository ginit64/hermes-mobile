package com.m57.hermescontrol.ui.signin

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.webkit.ClientCertRequest
import android.webkit.HttpAuthHandler
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.m57.hermescontrol.R
import com.m57.hermescontrol.data.local.AuthManager
import com.m57.hermescontrol.data.remote.ClientCertificates
import com.m57.hermescontrol.theme.HermesControlTheme
import com.m57.hermescontrol.ui.common.ExpressiveLinearProgressIndicator
import com.m57.hermescontrol.ui.common.HermesIconButton
import java.util.concurrent.atomic.AtomicBoolean

/**
 * In-app sign-in window for dashboards only reachable through a tunnel. The
 * WebView's HTTP(S) traffic is proxied through [SignInProxy] while loopback
 * redirects to the app's callback server stay direct.
 */
class TunnelSignInActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val session = TunnelSignInBrowser.attach(this)
        if (session == null) {
            finish()
            return
        }
        enableEdgeToEdge()
        setContent {
            TunnelSignInTheme {
                TunnelSignInScreen(
                    session = session,
                    onClose = { TunnelSignInBrowser.userClosed(this) },
                )
            }
        }
    }

    override fun onDestroy() {
        TunnelSignInBrowser.onActivityDestroyed(this, isFinishing)
        super.onDestroy()
    }
}

@Composable
private fun TunnelSignInTheme(content: @Composable () -> Unit) {
    val themePreference by AuthManager.themePreferenceFlow.collectAsStateWithLifecycle()
    val useDynamicColors by AuthManager.useDynamicColorsFlow.collectAsStateWithLifecycle()
    val themePreset by AuthManager.themePresetFlow.collectAsStateWithLifecycle()
    val customTheme by AuthManager.customThemeFlow.collectAsStateWithLifecycle()
    val chatFontScale by AuthManager.chatFontScaleFlow.collectAsStateWithLifecycle()
    HermesControlTheme(
        themePreference = themePreference,
        useDynamicColors = useDynamicColors,
        themePreset = themePreset,
        chatFontScale = chatFontScale,
        customTheme = customTheme,
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
            content = content,
        )
    }
}

@SuppressLint("SetJavaScriptEnabled")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TunnelSignInScreen(
    session: TunnelSignInSession,
    onClose: () -> Unit,
) {
    val ready by session.ready.collectAsStateWithLifecycle()
    var loading by remember { mutableStateOf(true) }
    val webView = remember { arrayOfNulls<WebView>(1) }
    val loaded = remember(session.url) { AtomicBoolean(false) }
    // The title follows the page, so the user sees when the identity provider is showing.
    var host by
        remember(session.url) {
            mutableStateOf(
                session.url
                    .toUri()
                    .host
                    .orEmpty(),
            )
        }
    val closeLabel = stringResource(R.string.tunnel_signin_close)

    BackHandler {
        val view = webView[0]
        if (view != null && view.canGoBack()) {
            view.goBack()
        } else {
            onClose()
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(
                            text = host,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        HermesIconButton(
                            imageVector = Icons.Filled.Close,
                            label = closeLabel,
                            onClick = onClose,
                        )
                    },
                    colors =
                        TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.surface,
                            titleContentColor = MaterialTheme.colorScheme.onSurface,
                            navigationIconContentColor = MaterialTheme.colorScheme.onSurface,
                        ),
                )
                if (loading) {
                    ExpressiveLinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
        },
    ) { paddingValues ->
        Column(
            modifier = Modifier.fillMaxSize().padding(paddingValues),
        ) {
            AndroidView(
                modifier = Modifier.fillMaxWidth().weight(1f),
                factory = { context ->
                    WebView(context).also { view ->
                        webView[0] = view
                        view.settings.apply {
                            javaScriptEnabled = true
                            domStorageEnabled = true
                            allowFileAccess = false
                            allowContentAccess = false
                            setSupportMultipleWindows(false)
                            javaScriptCanOpenWindowsAutomatically = false
                        }
                        view.webViewClient =
                            tunnelSignInWebViewClient(
                                session = session,
                                onLoadingChanged = { loading = it },
                                onPageHost = { host = it },
                            )
                    }
                },
                update = { view ->
                    if (ready && loaded.compareAndSet(false, true)) {
                        view.loadUrl(session.url)
                    }
                },
                onRelease = { view ->
                    view.stopLoading()
                    view.destroy()
                    if (webView[0] === view) webView[0] = null
                },
            )
        }
    }
}

private fun tunnelSignInWebViewClient(
    session: TunnelSignInSession,
    onLoadingChanged: (Boolean) -> Unit,
    onPageHost: (String) -> Unit,
): WebViewClient =
    object : WebViewClient() {
        override fun shouldOverrideUrlLoading(
            view: WebView,
            request: WebResourceRequest,
        ): Boolean {
            val scheme = request.url?.scheme.orEmpty()
            return !scheme.equals("http", ignoreCase = true) && !scheme.equals("https", ignoreCase = true)
        }

        override fun onPageStarted(
            view: WebView,
            url: String?,
            favicon: Bitmap?,
        ) {
            onLoadingChanged(true)
            url
                ?.toUri()
                ?.host
                ?.takeIf { it.isNotEmpty() }
                ?.let(onPageHost)
        }

        override fun onPageFinished(
            view: WebView,
            url: String?,
        ) {
            onLoadingChanged(false)
        }

        override fun onReceivedError(
            view: WebView,
            request: WebResourceRequest,
            error: WebResourceError,
        ) {
            if (request.isForMainFrame) onLoadingChanged(false)
        }

        override fun onReceivedSslError(
            view: WebView,
            handler: SslErrorHandler,
            error: SslError,
        ) {
            handler.cancel()
        }

        override fun onReceivedHttpAuthRequest(
            view: WebView,
            handler: HttpAuthHandler,
            host: String?,
            realm: String?,
        ) {
            if (host == "127.0.0.1" && realm == session.realm) {
                handler.proceed(session.username, session.password)
            } else {
                // The default WebViewClient behavior cancels the challenge.
                handler.cancel()
            }
        }

        override fun onReceivedClientCertRequest(
            view: WebView,
            request: ClientCertRequest,
        ) {
            val host = request.host
            val port = request.port
            val keyTypes = request.keyTypes
            val principals = request.principals
            Thread(
                {
                    val certificate =
                        try {
                            ClientCertificates.clientCertificate(host, port, keyTypes, principals)
                        } catch (_: Exception) {
                            null
                        }
                    Handler(Looper.getMainLooper()).post {
                        val cert = certificate
                        if (cert != null) {
                            runCatching { request.proceed(cert.first, cert.second) }
                        } else {
                            runCatching { request.cancel() }
                        }
                    }
                },
                "tunnel-signin-client-cert",
            ).apply {
                isDaemon = true
                start()
            }
        }
    }
