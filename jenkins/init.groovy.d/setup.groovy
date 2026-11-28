// Configuración inicial de Jenkins (sin asistente interactivo).
// Lee los valores desde variables de entorno del propio contenedor de
// Jenkins (pasadas con "docker run -e ..."); nunca quedan escritas aquí.
import hudson.security.*
import jenkins.model.*
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl
import com.cloudbees.plugins.credentials.*
import com.cloudbees.plugins.credentials.domains.Domain
import com.cloudbees.plugins.credentials.CredentialsScope
import hudson.util.Secret

def instance = Jenkins.get()
def env = System.getenv()

ACL.impersonate2(ACL.SYSTEM2, new Runnable() {
    void run() {
        def store = instance.getExtensionList(
            'com.cloudbees.plugins.credentials.SystemCredentialsProvider'
        )[0].getStore()

        def agregar = { id, valor, descripcion ->
            if (valor == null || valor.isEmpty()) {
                return
            }
            if (com.cloudbees.plugins.credentials.CredentialsProvider.lookupCredentialsInItemGroup(
                    StringCredentialsImpl.class, instance, null
                ).any { it.id == id }) {
                return
            }
            store.addCredentials(Domain.global(), new StringCredentialsImpl(
                CredentialsScope.GLOBAL, id, descripcion, Secret.fromString(valor)
            ))
        }
        agregar("tiendasegura-secret-key", env["TS_SECRET_KEY"], "SECRET_KEY de TiendaSegura (demo)")
        agregar("tiendasegura-admin-password", env["TS_ADMIN_PASSWORD"], "Password admin de TiendaSegura (demo)")
        agregar("tiendasegura-demo-password", env["TS_DEMO_PASSWORD"], "Password usuarios demo de TiendaSegura")
    }
})

def claveAdmin = env["JENKINS_ADMIN_PASSWORD"]
if (claveAdmin && !(instance.getSecurityRealm() instanceof HudsonPrivateSecurityRealm)) {
    def hudsonRealm = new HudsonPrivateSecurityRealm(false)
    hudsonRealm.createAccount("admin", claveAdmin)
    instance.setSecurityRealm(hudsonRealm)
    def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
    strategy.setAllowAnonymousRead(false)
    instance.setAuthorizationStrategy(strategy)
    instance.save()
}

println("Configuración inicial de Jenkins completada.")
