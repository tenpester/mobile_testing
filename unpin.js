/*
 * unpin.js - multi-stack TLS certificate-pinning bypass (Frida)
 * -----------------------------------------------------------------
 * Targets, in one pass:
 *   Java layer  - SSLContext TrustManager replacement (broadest),
 *                 OkHttp3 CertificatePinner, Conscrypt TrustManagerImpl
 *   Native layer- BoringSSL SSL_[CTX_]set_custom_verify + SSL_get_verify_result
 *                 (this is what catches Cronet / native-pinned data APIs)
 *
 * Usage (spawn so hooks land before any TLS init):
 *   frida -U -f <package.name> -l unpin.js
 *
 * Requires frida-server running on the device (matching client version).
 *
 * NOTE on statically-linked stacks (Flutter / monolithic Cronet):
 *   If the native section prints "no BoringSSL custom_verify exports found",
 *   the TLS code is statically linked with stripped symbols (common in
 *   libflutter.so and some Chromium monolith builds). That needs a
 *   pattern-scan hook instead of export lookup - see the companion note.
 */

setTimeout(function () {

  // =========================== JAVA ===============================
  Java.perform(function () {
    console.log('[*] unpin.js: Java hooks installing');

    // 1. Universal: replace TrustManagers passed to every SSLContext.init
    try {
      var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
      var SSLContext = Java.use('javax.net.ssl.SSLContext');

      var TrustAll = Java.registerClass({
        name: 'com.pentest.TrustAll',
        implements: [X509TrustManager],
        methods: {
          checkClientTrusted: function (chain, authType) {},
          checkServerTrusted: function (chain, authType) {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var tms = [TrustAll.$new()];

      var init = SSLContext.init.overload(
        '[Ljavax.net.ssl.KeyManager;',
        '[Ljavax.net.ssl.TrustManager;',
        'java.security.SecureRandom');
      init.implementation = function (km, tm, sr) {
        console.log('[+] SSLContext.init() -> permissive TrustManager');
        init.call(this, km, tms, sr);
      };
    } catch (e) { console.log('[-] SSLContext hook: ' + e); }

    // 2. OkHttp3 CertificatePinner (all common overloads)
    ['java.lang.String,java.util.List',
     'java.lang.String,java.security.cert.Certificate',
     'java.lang.String,[Ljava.security.cert.Certificate;'
    ].forEach(function (sig) {
      try {
        var CP = Java.use('okhttp3.CertificatePinner');
        CP.check.overload.apply(CP.check, sig.split(',')).implementation = function () {
          console.log('[+] OkHttp CertificatePinner.check() bypassed');
          return;
        };
      } catch (e) {}
    });

    // 3. Conscrypt TrustManagerImpl - verifyChain is what apps actually hit
    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TMI.verifyChain.implementation = function (chain, anchors, host, clientAuth, ocsp, sct) {
        console.log('[+] TrustManagerImpl.verifyChain() bypassed: ' + host);
        return chain;
      };
    } catch (e) {}
    try {
      var TMI2 = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TMI2.checkServerTrusted.overload(
        '[Ljava.security.cert.X509Certificate;', 'java.lang.String'
      ).implementation = function (chain, authType) {
        console.log('[+] TrustManagerImpl.checkServerTrusted() bypassed');
        return Java.use('java.util.ArrayList').$new();
      };
    } catch (e) {}

    console.log('[*] Java hooks done');
  });

  // ========================== NATIVE ==============================
  // BoringSSL (used by Cronet, gRPC, Flutter, many native pinners).
  try {
    var found = false;

    ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify'].forEach(function (fn) {
      var addr = Module.findExportByName(null, fn);
      if (addr) {
        Interceptor.attach(addr, {
          onEnter: function (args) {
            // args[2] = verify callback; swap for one returning ssl_verify_ok (0)
            args[2] = new NativeCallback(function (ssl, out_alert) {
              return 0;
            }, 'int', ['pointer', 'pointer']);
          }
        });
        console.log('[+] native hook: ' + fn);
        found = true;
      }
    });

    var gvr = Module.findExportByName(null, 'SSL_get_verify_result');
    if (gvr) {
      Interceptor.replace(gvr, new NativeCallback(function (ssl) {
        return 0; // X509_V_OK
      }, 'long', ['pointer']));
      console.log('[+] native hook: SSL_get_verify_result');
      found = true;
    }

    if (!found) {
      console.log('[-] no BoringSSL custom_verify exports found ' +
                  '(statically linked / stripped - likely Flutter or Cronet monolith; ' +
                  'needs a pattern-scan hook)');
    }
  } catch (e) { console.log('[-] native hook: ' + e); }

}, 0);
