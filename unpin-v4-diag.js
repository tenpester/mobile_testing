/*
 * unpin-v4-diag.js - diagnostic build
 * Verbose: logs EVERY call to SSL_[CTX_]set_custom_verify (module, mode,
 * callback addr) so we can see whether Cronet's stable_cronet_libssl.so
 * verify registration ever fires after our hook, and whether it's being
 * wrapped. Keeps the crash-safe onLeave coercion from v3.
 *
 * Usage:  frida -U -f <package> -l unpin-v4-diag.js
 * Then:   complete login, trigger a data call (balance), and copy ALL
 *         [hook]/[wrap] lines.
 */

var wrappedFns = {};
var wrappedCbs = {};

function modOf(addr) {
  var m = Process.findModuleByAddress(addr);
  return m ? m.name : '??';
}

function wrapCallback(cb) {
  if (!cb || cb.isNull()) return;
  var key = cb.toString();
  if (wrappedCbs[key]) { console.log('    (cb already wrapped: ' + key + ' in ' + modOf(cb) + ')'); return; }
  wrappedCbs[key] = true;
  try {
    Interceptor.attach(cb, {
      onLeave: function (retval) {
        if (!retval.isNull() && retval.toInt32() !== 0) retval.replace(0);
      }
    });
    console.log('    [wrap] verify callback @ ' + key + '  (' + modOf(cb) + ')');
  } catch (e) { console.log('    [wrap-fail] ' + key + ': ' + e); }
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
            console.log('[hook] ' + fn + ' @ ' + m.name +
                        '  mode=' + args[1].toInt32() + '  cb=' + args[2]);
            wrapCallback(args[2]);
          }
        });
        console.log('[+] watching ' + fn + ' @ ' + m.name);
      } catch (e) { console.log('[-] attach ' + key + ': ' + e); }
    });
  });
}

setTimeout(function () {
  try { hookNativeTLS(); } catch (e) { console.log('[-] hookNativeTLS: ' + e); }
  [1000, 2500, 5000, 8000].forEach(function (t) {
    setTimeout(function () { try { hookNativeTLS(); } catch (e) {} }, t);
  });

  Java.perform(function () {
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
    } catch (e) {}
    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TMI.verifyChain.implementation = function (chain) { return chain; };
    } catch (e) {}
    console.log('[*] Java hooks done');
  });
}, 0);
