import hudson.security.*
import jenkins.model.*
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl
import com.cloudbees.plugins.credentials.*
import com.cloudbees.plugins.credentials.domains.Domain
import com.cloudbees.plugins.credentials.CredentialsScope
import hudson.util.Secret
def instance = Jenkins.get()

ACL.impersonate2(ACL.SYSTEM2, new Runnable() {
    void run() {
        // Credenciales que usa el Jenkinsfile (claves de demostración, no de producción)
        def store = instance.getExtensionList(
            'com.cloudbees.plugins.credentials.SystemCredentialsProvider'
        )[0].getStore()

        def agregar = { id, valor, descripcion ->
            if (com.cloudbees.plugins.credentials.CredentialsProvider.lookupCredentialsInItemGroup(
                    StringCredentialsImpl.class, instance, null
                ).any { it.id == id }) {
                return
            }
            store.addCredentials(Domain.global(), new StringCredentialsImpl(
                CredentialsScope.GLOBAL, id, descripcion, Secret.fromString(valor)
            ))
        }
        agregar("tiendasegura-secret-key", System.getenv("TS_SECRET_KEY"), "SECRET_KEY de TiendaSegura (demo)")
        agregar("tiendasegura-admin-password", System.getenv("TS_ADMIN_PASSWORD"), "Password admin de TiendaSegura (demo)")
        agregar("tiendasegura-demo-password", System.getenv("TS_DEMO_PASSWORD"), "Password usuarios demo de TiendaSegura")
    }
})

// Usuario administrador (sin asistente interactivo de primer uso) - al final,
// para no perder permisos de SYSTEM mientras se configuran las credenciales.
def hudsonRealm = new HudsonPrivateSecurityRealm(false)
hudsonRealm.createAccount("admin", System.getenv("JENKINS_ADMIN_PASSWORD"))
instance.setSecurityRealm(hudsonRealm)
def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
strategy.setAllowAnonymousRead(false)
instance.setAuthorizationStrategy(strategy)
instance.save()

println("Configuración inicial de Jenkins completada.")
