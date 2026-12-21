/*
 * unpin-v2.js - Frida 17-compatible multi-stack TLS pinning bypass
 * -----------------------------------------------------------------
 * Fixes the Frida 17 API breakage (Module.findExportByName static removed)
 * and hooks the native verify callback in EVERY module that exports it,
 * so Cronet's stable_cronet_libssl.so and Conscrypt's libssl are both
 * covered - not just the first match found.
 *
 * Layers:
 *   Java   - SSLContext TrustManager swap, OkHttp CertificatePinner,
 *            Conscrypt TrustManagerImpl
 *   Native - BoringSSL SSL_[CTX_]set_custom_verify (forces verify OK),
 *            SSL_get_verify_result (-> X509_V_OK), across all modules
 *
 * Usage:  frida -U -f <package> -l unpin-v2.js
 *
 * NOTE: This does NOT cover Flutter's statically-linked BoringSSL inside
 *       libflutter.so (stripped symbols, no exports to hook). If traffic
 *       routed through dart:io still fails after this, see the Flutter
 *       note in the chat - that path needs a pattern-scan on libflutter.so.
 */

function hookNativeTLS() {
  var verifyNames = ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify'];
  var hooked = 0;

  Process.enumerateModules().forEach(function (m) {
    // only bother with crypto/tls-bearing libs (keeps the log readable)
    if (!/ssl|cronet|crypto|boringssl|conscrypt|flutter|pki/i.test(m.name)) return;

    verifyNames.forEach(function (fn) {
      var addr = m.findExportByName(fn);
      if (!addr) return;
      try {
        Interceptor.attach(addr, {
          onEnter: function (args) {
            // args[2] = callback(SSL*, uint8_t* out_alert) -> ssl_verify_result_t
            // replace with one that always returns ssl_verify_ok (0)
            args[2] = new NativeCallback(function (ssl, out_alert) {
              return 0;
            }, 'int', ['pointer', 'pointer']);
          }
        });
        console.log('[+] custom_verify hooked: ' + fn + ' @ ' + m.name);
        hooked++;
      } catch (e) {
        console.log('[-] attach failed ' + fn + ' @ ' + m.name + ': ' + e);
      }
    });

    var gvr = m.findExportByName('SSL_get_verify_result');
    if (gvr) {
      try {
        Interceptor.replace(gvr, new NativeCallback(function (ssl) {
          return 0; // X509_V_OK
        }, 'long', ['pointer']));
        console.log('[+] SSL_get_verify_result hooked @ ' + m.name);
        hooked++;
      } catch (e) {}
    }
  });

  if (hooked === 0) {
    console.log('[-] no native BoringSSL verify exports found in any module ' +
                '(Flutter-only / fully static - needs libflutter.so pattern scan)');
  } else {
    console.log('[*] native hooks installed: ' + hooked);
  }
}

setTimeout(function () {

  // ---- native first: Cronet/Conscrypt BoringSSL ----
  try { hookNativeTLS(); } catch (e) { console.log('[-] hookNativeTLS: ' + e); }

  // re-scan shortly after, in case Cronet libs load slightly later
  setTimeout(function () {
    try { hookNativeTLS(); } catch (e) {}
  }, 2000);

  // ---- Java layer ----
  Java.perform(function () {
    console.log('[*] Java hooks installing');

    try {
      var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
      var SSLContext = Java.use('javax.net.ssl.SSLContext');
      var TrustAll = Java.registerClass({
        name: 'com.pentest.TrustAll',
        implements: [X509TrustManager],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var tms = [TrustAll.$new()];
      var init = SSLContext.init.overload(
        '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
      init.implementation = function (km, tm, sr) {
        init.call(this, km, tms, sr);
      };
      console.log('[+] SSLContext.init TrustManager swap armed');
    } catch (e) { console.log('[-] SSLContext: ' + e); }

    ['java.lang.String,java.util.List',
     'java.lang.String,java.security.cert.Certificate',
     'java.lang.String,[Ljava.security.cert.Certificate;'
    ].forEach(function (sig) {
      try {
        var CP = Java.use('okhttp3.CertificatePinner');
        CP.check.overload.apply(CP.check, sig.split(',')).implementation = function () { return; };
      } catch (e) {}
    });

    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TMI.verifyChain.implementation = function (chain, anchors, host, clientAuth, ocsp, sct) {
        return chain;
      };
    } catch (e) {}

    console.log('[*] Java hooks done');
  });

}, 0);
