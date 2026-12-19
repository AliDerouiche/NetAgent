package com.epidor.netagent

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

/**
 * Récupère la liste des applications installées sur la tablette.
 *
 * Nécessite la permission QUERY_ALL_PACKAGES (déclarée dans le manifeste)
 * pour voir les autres apps depuis Android 11 (API 30) — restriction du
 * Play Store, mais SANS IMPACT ici puisque NetAgent est distribué en
 * interne (APK direct), pas publié sur le Play Store.
 *
 * La détection "nouvelle app installée" se fait côté serveur (diff entre
 * deux inventaires successifs), pas ici — plus simple et plus robuste
 * qu'un BroadcastReceiver PACKAGE_ADDED, et suffisant vu le cycle de
 * télémétrie de 20s.
 */
object AppInventoryCollector {

    fun collect(context: Context): List<AppInfo> {
        return try {
            val pm = context.packageManager
            val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)

            apps.mapNotNull { appInfo ->
                try {
                    val pkgName = appInfo.packageName
                    val appName = try {
                        pm.getApplicationLabel(appInfo).toString()
                    } catch (e: Exception) {
                        pkgName
                    }
                    val packageInfo = try {
                        pm.getPackageInfo(pkgName, 0)
                    } catch (e: Exception) {
                        null
                    }
                    val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val installer = getInstallerPackageName(pm, pkgName)

                    AppInfo(
                        packageName = pkgName,
                        appName = appName,
                        versionName = packageInfo?.versionName,
                        firstInstallTime = packageInfo?.firstInstallTime ?: 0L,
                        isSystemApp = isSystem,
                        installerPackageName = installer
                    )
                } catch (e: Exception) {
                    null   // on ignore silencieusement une app illisible plutôt que de faire échouer tout l'inventaire
                }
            }
        } catch (e: Exception) {
            emptyList()   // QUERY_ALL_PACKAGES refusée ou erreur inattendue -> liste vide, pas de crash
        }
    }

    @Suppress("DEPRECATION")
    private fun getInstallerPackageName(pm: PackageManager, packageName: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                pm.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            null
        }
    }
}
