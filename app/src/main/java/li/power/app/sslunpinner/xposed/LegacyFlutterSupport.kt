package li.power.app.sslunpinner.xposed

import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import java.io.File
import java.lang.reflect.Method

internal object LegacyFlutterSupport {
    fun install(classLoader: ClassLoader, packageName: String, log: (String) -> Unit) {
        log("Flutter: installing legacy load hook for $packageName")
        val loader = FlutterBypassLoader(classLoader, packageName, log)
        val runtimeMethod = Runtime::class.java.declaredMethods.firstOrNull {
            it.name == "loadLibrary0" && it.parameterTypes.size == 2
        }
        val systemMethod = System::class.java.declaredMethods.firstOrNull {
            it.name == "loadLibrary" && it.parameterTypes.contentEquals(arrayOf(String::class.java))
        }
        val method = runtimeMethod ?: systemMethod
        if (method == null) {
            log("Flutter: no Runtime.loadLibrary0 or System.loadLibrary method found")
            return
        }

        runCatching {
            XposedBridge.hookMethod(method, object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (loader.patchAndLoad(param.args)) {
                        param.result = null
                    }
                }
            })
            log("Flutter: legacy hook installed on ${method.declaringClass.name}.${method.name}")
        }.onFailure {
            log("Flutter: failed to install legacy load hook: ${it.message}")
        }
    }
}

internal class FlutterBypassLoader(
    private val appClassLoader: ClassLoader,
    private val packageName: String,
    private val log: (String) -> Unit,
) {
    @Volatile
    private var patched = false

    fun patchAndLoad(args: Array<Any?>): Boolean {
        val libraryName = args.filterIsInstance<String>().lastOrNull() ?: return false
        if (libraryName != "flutter" || patched) return false

        log("Flutter: intercepted loadLibrary(\"flutter\")")
        val arch = FlutterSslPatcher.detectArch()
        val source = findSourceLibrary() ?: run {
            log("Flutter: libflutter.so not found for package $packageName")
            return false
        }
        val cacheDir = findCacheDir() ?: File("/data/data/$packageName/cache")
        if (!cacheDir.exists() && !cacheDir.mkdirs()) {
            log("Flutter: failed to create cache directory ${cacheDir.absolutePath}")
            return false
        }

        val patchedLibrary = File(cacheDir, "libflutter_patched.so")
        log("Flutter: patching ${source.absolutePath} -> ${patchedLibrary.absolutePath}")
        if (!FlutterSslPatcher.patchLibrary(source, patchedLibrary, arch)) {
            log("Flutter: no supported TLS verifier pattern matched")
            return false
        }

        return runCatching {
            loadPatchedLibrary(patchedLibrary, args)
            patched = true
            log("Flutter: loaded patched libflutter.so successfully")
            true
        }.getOrElse {
            log("Flutter: failed to load patched library: ${it.javaClass.name}: ${it.message}")
            false
        }
    }

    private fun findSourceLibrary(): File? {
        runCatching {
            val findLibrary = appClassLoader.javaClass.getMethod("findLibrary", String::class.java)
            val path = findLibrary.invoke(appClassLoader, "flutter") as? String
            if (path != null) {
                val file = File(path)
                if (file.exists()) return file
            }
        }

        runCatching {
            val application = currentApplication() ?: return@runCatching
            val appInfo = application.javaClass.getMethod("getApplicationInfo").invoke(application)
            val nativeLibraryDir = appInfo.javaClass.getField("nativeLibraryDir").get(appInfo) as? String
            if (nativeLibraryDir != null) {
                val file = File(nativeLibraryDir, "libflutter.so")
                if (file.exists()) return file
            }
        }

        return runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.filter { it.contains("libflutter.so") }
                    .map { File(it.substringAfterLast(' ').trim()) }
                    .firstOrNull { it.isAbsolute && it.exists() }
            }
        }.getOrNull()
    }

    private fun findCacheDir(): File? {
        return runCatching {
            currentApplication()?.javaClass?.getMethod("getCacheDir")?.invoke(currentApplication()) as? File
        }.getOrNull()
    }

    private fun currentApplication(): Any? {
        val activityThread = Class.forName("android.app.ActivityThread")
        return activityThread.getMethod("currentApplication").invoke(null)
    }

    private fun loadPatchedLibrary(file: File, args: Array<Any?>) {
        val runtime = Runtime.getRuntime()
        val callerClass = args.firstOrNull { it is Class<*> } as? Class<*>
            ?: findClass("io.flutter.embedding.engine.FlutterJNI")

        if (callerClass != null && invokeRuntimeLoad(
                runtime,
                "load0",
                arrayOf(Class::class.java, String::class.java),
                arrayOf(callerClass, file.absolutePath),
            )
        ) {
            return
        }
        if (invokeRuntimeLoad(
                runtime,
                "load0",
                arrayOf(ClassLoader::class.java, String::class.java),
                arrayOf(appClassLoader, file.absolutePath),
            )
        ) {
            return
        }
        if (invokeRuntimeLoad(
                runtime,
                "load",
                arrayOf(String::class.java, ClassLoader::class.java),
                arrayOf(file.absolutePath, appClassLoader),
            )
        ) {
            return
        }

        val nativeLoad = findRuntimeMethod(
            runtime,
            "nativeLoad",
            arrayOf(String::class.java, ClassLoader::class.java),
        )
        if (nativeLoad != null) {
            nativeLoad.isAccessible = true
            val error = nativeLoad.invoke(runtime, file.absolutePath, appClassLoader) as? String
            if (error == null) return
            throw UnsatisfiedLinkError(error)
        }

        System.load(file.absolutePath)
    }

    private fun invokeRuntimeLoad(
        runtime: Runtime,
        name: String,
        parameterTypes: Array<Class<*>>,
        args: Array<Any?>,
    ): Boolean {
        val method = findRuntimeMethod(runtime, name, parameterTypes) ?: return false
        return runCatching {
            method.isAccessible = true
            method.invoke(runtime, *args)
            true
        }.getOrDefault(false)
    }

    private fun findRuntimeMethod(
        runtime: Runtime,
        name: String,
        parameterTypes: Array<Class<*>>,
    ): Method? {
        return runtime.javaClass.declaredMethods.firstOrNull {
            it.name == name && it.parameterTypes.contentEquals(parameterTypes)
        }
    }

    private fun findClass(name: String): Class<*>? {
        return runCatching { Class.forName(name, false, appClassLoader) }.getOrNull()
    }
}
