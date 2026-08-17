package li.power.app.sslunpinner.xposed

import android.util.Log
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam
import java.lang.reflect.Constructor
import java.lang.reflect.Member
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.ArrayList
import java.util.Collections
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class LegacySslUnpinModule : IXposedHookLoadPackage {

    private lateinit var appClassLoader: ClassLoader
    private val hookedMembers = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val dynamicHooks = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())

    override fun handleLoadPackage(param: LoadPackageParam) {
        if (!param.isFirstApplication) return
        if (!ModuleEntryPointGuard.claimLegacy()) {
            logMessage("Skipping legacy entry point because the modern entry point already initialized this process")
            return
        }

        appClassLoader = param.classLoader
        logMessage("SSLUnpinner legacy API loaded in process: ${param.processName}")

        var installed = 0
        for (spec in SslUnpinModule.HOOK_SPECS) {
            installed += installHookSpec(param.classLoader, spec)
        }
        installSslPeerUnverifiedConstructorHooks(param.classLoader)
        logMessage("Installed $installed legacy SSL bypass hooks for ${param.packageName}")

        LegacyFlutterSupport.install(param.classLoader, param.packageName, ::logMessage)
    }

    private fun installHookSpec(classLoader: ClassLoader, spec: SslUnpinModule.HookSpec): Int {
        val targetClass = findClass(spec.className, classLoader) ?: return 0
        val methods = collectMethods(targetClass, spec.methodName).filter { methodMatchesSpec(it, spec) }
        return methods.count { installMethodHook(it, spec.action) }
    }

    private fun installMethodHook(method: Method, action: SslUnpinModule.HookAction): Boolean {
        if (Modifier.isAbstract(method.modifiers)) return false
        val key = method.toGenericString()
        if (!hookedMembers.add(key)) return false

        return runCatching {
            XposedBridge.hookMethod(method, actionHook(action))
            true
        }.getOrElse {
            hookedMembers.remove(key)
            logMessage("Failed to hook ${method.declaringClass.name}.${method.name}: ${it.message}")
            false
        }
    }

    private fun actionHook(action: SslUnpinModule.HookAction) = object : XC_MethodHook() {
        override fun beforeHookedMethod(param: MethodHookParam) {
            when (action) {
                SslUnpinModule.HookAction.SKIP_VOID -> param.result = null
                SslUnpinModule.HookAction.RETURN_TRUE -> param.result = true
                SslUnpinModule.HookAction.RETURN_FALSE -> param.result = false
                SslUnpinModule.HookAction.RETURN_NULL -> param.result = null
                SslUnpinModule.HookAction.RETURN_ARG0 -> param.result = param.args.firstOrNull()
                SslUnpinModule.HookAction.RETURN_EMPTY_LIST -> param.result = ArrayList<Any>()
                SslUnpinModule.HookAction.RETURN_SAFE_DEFAULT -> param.result = defaultResultForMember(param.method)
                SslUnpinModule.HookAction.PROCEED_SSL_ERROR_HANDLER -> {
                    proceedSslErrorHandler(param.args)
                    param.result = null
                }
                SslUnpinModule.HookAction.PROCEED_INTERCEPTOR_CHAIN -> {
                    param.result = proceedInterceptorChain(param.args.firstOrNull())
                }
                SslUnpinModule.HookAction.FORCE_ARG0_TRUE -> {
                    if (param.args.isNotEmpty()) param.args[0] = true
                }
                SslUnpinModule.HookAction.REPLACE_TRUST_MANAGERS -> {
                    if (param.args.size > 1) param.args[1] = TRUST_ALL_MANAGERS
                }
            }
        }
    }

    private fun installSslPeerUnverifiedConstructorHooks(classLoader: ClassLoader) {
        val exceptionClass = findClass(SSLPeerUnverifiedException::class.java.name, classLoader) ?: return
        for (constructor in exceptionClass.declaredConstructors) {
            installConstructorHook(constructor)
        }
    }

    private fun installConstructorHook(constructor: Constructor<*>) {
        val key = constructor.toGenericString()
        if (!hookedMembers.add(key)) return

        runCatching {
            XposedBridge.hookMethod(constructor, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    handleSslPeerUnverified()
                }
            })
        }.onFailure {
            hookedMembers.remove(key)
            logMessage("Failed to hook constructor ${constructor.declaringClass.name}: ${it.message}")
        }
    }

    private fun handleSslPeerUnverified() {
        val stack = Thread.currentThread().stackTrace
        val index = stack.indexOfFirst { it.className == SSLPeerUnverifiedException::class.java.name }
        if (index < 0 || index + 1 >= stack.size) return

        val caller = stack[index + 1]
        if (
            caller.className == "com.android.org.conscrypt.ActiveSession" ||
            caller.className == "com.google.android.gms.org.conscrypt.ActiveSession"
        ) {
            return
        }

        val dynamicKey = "${caller.className}#${caller.methodName}"
        if (!dynamicHooks.add(dynamicKey)) return

        val targetClass = findClass(caller.className, appClassLoader) ?: return
        val installed = collectMethods(targetClass, caller.methodName).count {
            installMethodHook(it, SslUnpinModule.HookAction.RETURN_SAFE_DEFAULT)
        }
        if (installed > 0) {
            logMessage("Dynamic SSLPeerUnverifiedException bypass patched ${caller.className}.${caller.methodName} ($installed overloads)")
        }
    }

    private fun defaultResultForMember(member: Member): Any? {
        val type = (member as? Method)?.returnType ?: return null
        return when (type) {
            Void.TYPE -> null
            Boolean::class.javaPrimitiveType, java.lang.Boolean::class.java -> true
            Integer::class.javaPrimitiveType, java.lang.Integer::class.java -> 0
            Long::class.javaPrimitiveType, java.lang.Long::class.java -> 0L
            Float::class.javaPrimitiveType, java.lang.Float::class.java -> 0f
            Double::class.javaPrimitiveType, java.lang.Double::class.java -> 0.0
            Short::class.javaPrimitiveType, java.lang.Short::class.java -> 0.toShort()
            Byte::class.javaPrimitiveType, java.lang.Byte::class.java -> 0.toByte()
            Char::class.javaPrimitiveType, java.lang.Character::class.java -> '\u0000'
            else -> null
        }
    }

    private fun proceedSslErrorHandler(args: Array<Any?>) {
        val handler = args.getOrNull(1) ?: return
        runCatching {
            handler.javaClass.methods.firstOrNull {
                it.name == "proceed" && it.parameterCount == 0
            }?.invoke(handler)
        }
    }

    private fun proceedInterceptorChain(chain: Any?): Any? {
        if (chain == null) return null
        return runCatching {
            val requestMethod = chain.javaClass.methods.firstOrNull {
                it.name == "request" && it.parameterCount == 0
            } ?: return null
            val proceedMethod = chain.javaClass.methods.firstOrNull {
                it.name == "proceed" && it.parameterCount == 1
            } ?: return null
            proceedMethod.invoke(chain, requestMethod.invoke(chain))
        }.getOrNull()
    }

    private fun findClass(className: String, classLoader: ClassLoader?): Class<*>? {
        return runCatching {
            Class.forName(className, false, classLoader)
        }.recoverCatching {
            Class.forName(className, false, null)
        }.getOrNull()
    }

    private fun collectMethods(targetClass: Class<*>, methodName: String): List<Method> {
        val methods = LinkedHashMap<String, Method>()
        var current: Class<*>? = targetClass
        while (current != null) {
            for (method in current.declaredMethods) {
                if (method.name == methodName) methods.putIfAbsent(method.toGenericString(), method)
            }
            current = current.superclass
        }
        for (method in targetClass.methods) {
            if (method.name == methodName) methods.putIfAbsent(method.toGenericString(), method)
        }
        return methods.values.toList()
    }

    private fun methodMatchesSpec(method: Method, spec: SslUnpinModule.HookSpec): Boolean {
        val expected = spec.parameterTypes ?: return true
        return method.parameterTypes.map { normalizeTypeName(it.typeName) } == expected.map(::normalizeTypeName)
    }

    private fun normalizeTypeName(typeName: String): String {
        val value = typeName.trim()
        if (!value.startsWith("[")) return value

        var depth = 0
        var index = 0
        while (index < value.length && value[index] == '[') {
            depth++
            index++
        }
        val descriptor = value.substring(index)
        val base = when (descriptor) {
            "V" -> "void"
            "Z" -> "boolean"
            "B" -> "byte"
            "C" -> "char"
            "S" -> "short"
            "I" -> "int"
            "J" -> "long"
            "F" -> "float"
            "D" -> "double"
            else -> if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
                descriptor.substring(1, descriptor.length - 1).replace('/', '.')
            } else {
                descriptor
            }
        }
        return buildString {
            append(base)
            repeat(depth) { append("[]") }
        }
    }

    private fun logMessage(message: String) {
        XposedBridge.log("SSLUnpinner: $message")
        Log.d("SSLUnpinner", message)
    }

    private class TrustAllManager : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
    }

    companion object {
        private val TRUST_ALL_MANAGERS: Array<TrustManager> = arrayOf(TrustAllManager())
    }
}
