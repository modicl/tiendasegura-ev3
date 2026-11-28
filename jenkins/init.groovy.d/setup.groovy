import hudson.security.*
import jenkins.model.*
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl
import com.cloudbees.plugins.credentials.*
import com.cloudbees.plugins.credentials.domains.Domain
import com.cloudbees.plugins.credentials.CredentialsScope
import hudson.util.Secret

def instance = Jenkins.get()

def hudsonRealm = new HudsonPrivateSecurityRealm(false)
hudsonRealm.createAccount("admin", "J3nkAdm1n#2026!")
instance.setSecurityRealm(hudsonRealm)
def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
strategy.setAllowAnonymousRead(false)
instance.setAuthorizationStrategy(strategy)
instance.save()

def store = instance.getExtensionList('com.cloudbees.plugins.credentials.SystemCredentialsProvider')[0].getStore()
def agregar = { id, valor, descripcion ->
    store.addCredentials(Domain.global(), new StringCredentialsImpl(CredentialsScope.GLOBAL, id, descripcion, Secret.fromString(valor)))
}
agregar("tiendasegura-secret-key", "409b05d7ee0461672497542a75ce5fb306a21d22310a157b72956e8ff57241bf", "SECRET_KEY de TiendaSegura (demo)")
agregar("tiendasegura-admin-password", "D3m0Admin#2026!", "Password admin de TiendaSegura (demo)")
agregar("tiendasegura-demo-password", "D3m0User#2026!", "Password usuarios demo de TiendaSegura")

instance.save()
println("Configuración inicial de Jenkins completada.")
