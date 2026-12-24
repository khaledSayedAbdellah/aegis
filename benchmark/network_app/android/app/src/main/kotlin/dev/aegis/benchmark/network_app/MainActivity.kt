package dev.aegis.benchmark.network_app

import android.os.Bundle
import android.util.Log
import io.flutter.FlutterInjector
import io.flutter.embedding.android.FlutterActivity
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/** The native calls; lib/main.dart has the others. */
class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val asset = FlutterInjector.instance().flutterLoader().getLookupKeyForAsset("assets/pins.json")
        val pins = JSONObject(assets.open(asset).bufferedReader().use { it.readText() })

        // Pinned in network_security_config.xml, which build.gradle.kts makes.
        get("www.example.org") {
            (URL("https://$it/").openConnection() as HttpsURLConnection).responseCode
        }
        get("example.edu") { OkHttpClient().call(it) }
        get("www.example.edu") {
            val pin = "sha256/" + pins.getJSONObject(it).getString("publicKey")
            OkHttpClient.Builder()
                .certificatePinner(CertificatePinner.Builder().add(it, pin).build())
                .build()
                .call(it)
        }
    }

    private fun OkHttpClient.call(host: String) =
        newCall(Request.Builder().url("https://$host/").build()).execute().close()

    private fun get(host: String, call: (String) -> Unit) = thread {
        try {
            call(host)
            Log.i("NETBENCH", "NETBENCH $host OK")
        } catch (e: Exception) {
            Log.i("NETBENCH", "NETBENCH $host FAIL $e")
        }
    }
}
