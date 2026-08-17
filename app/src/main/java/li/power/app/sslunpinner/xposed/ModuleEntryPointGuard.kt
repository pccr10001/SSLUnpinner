package li.power.app.sslunpinner.xposed

internal object ModuleEntryPointGuard {
    private const val OWNER_PROPERTY = "li.power.app.sslunpinner.entrypoint"

    fun claimModern(): Boolean = claim("modern")

    fun claimLegacy(): Boolean = claim("legacy")

    private fun claim(entryPoint: String): Boolean {
        synchronized(System.getProperties()) {
            val current = System.getProperty(OWNER_PROPERTY)
            if (current != null) return current == entryPoint
            System.setProperty(OWNER_PROPERTY, entryPoint)
            return true
        }
    }
}
