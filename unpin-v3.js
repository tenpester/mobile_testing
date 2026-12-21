/*
 * unpin-v3.js - crash-safe Frida 17 TLS pinning bypass (Cronet/BoringSSL + Java)
 * -----------------------------------------------------------------------------
 * v2 replaced Cronet's custom_verify callback outright, which left Chromium's
 * verify-result state unpopulated -> internal CHECK -> abort() (SIGABRT seen on
 * the Firebase/gRPC network thread). This version instead WRAPS the original
 * callback and only coerces its RETURN value to ssl_verify_ok(0) in onLeave,
 * so Chromium's own verification runs fully and its state stays consistent.
 *
 * Usage:  frida -U -f <package> -l unpin-v3.js
 */

var wrappedFns = {};   // "module!fn" -> true   (outer set_custom_verify sites)
var wrappedCbs = {};   // callback addr -> true (inner verify callbacks)

function wrapCallback(cb) {
  if (!cb || cb.isNull()) return;
  var key = cb.toString();
  if (wrappedCbs[key]) return;
  wrappedCbs[key] = true;
  try {
    Interceptor.attach(cb, {
      onLeave: function (retval) {
        // ssl_verify_result_t: ok=0, invalid=1, retry=2. Force non-ok -> ok.
        if (!retval.isNull() && retval.toInt32() !== 0) {
          retval.replace(0);
        }
      }
    });
    console.log('[+] wrapped verify callback @ ' + key);
  } catch (e) {
    console.log('[-] wrap cb @ ' + key + ': ' + e);
  }
}

function hookNativeTLS() {
  ['SSL_CTX_set_custom_verify', 'SSL_set_custom_verify'].forEach(function (fn) {
    Process.enumerateModules().forEach(function (m) {
      if (!/ssl|cronet|crypto|boringssl|conscrypt|flutter|pki/i.test(m.name)) return;
      var addr = m.findExportByName(fn);
      if (!addr) return;
      var key = m.name + '!' + fn;
      if (wrappedFns[key]) return;
      wrappedFns[key] = true;
      try {
        Interceptor.attach(addr, {
          onEnter: function (args) {
            // args[2] is the verify callback being registered - wrap it
            wrapCallback(args[2]);
          }
        });
        console.log('[+] watching ' + fn + ' @ ' + m.name);
      } catch (e) {
        console.log('[-] attach ' + key + ': ' + e);
      }
    });
  });
}

setTimeout(function () {
  // native first, then re-scan for libs that load slightly after resume
  try { hookNativeTLS(); } catch (e) { console.log('[-] hookNativeTLS: ' + e); }
  setTimeout(function () { try { hookNativeTLS(); } catch (e) {} }, 1500);
  setTimeout(function () { try { hookNativeTLS(); } catch (e) {} }, 4000);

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
      init.implementation = function (km, tm, sr) { init.call(this, km, tms, sr); };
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
