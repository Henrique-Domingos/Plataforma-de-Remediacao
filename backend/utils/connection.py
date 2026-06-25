import ssl
from ldap3 import Server, Connection, SASL, GSSAPI, NTLM, ALL, Tls
from backend.utils.logger import setup_logger

logger = setup_logger("LDAPConnectionManager")

class LDAPConnectionManager:
    
    def __init__(self, domain, username, password, target_fqdn, auth_type="NTLM"):
        self.domain = domain
        self.username = username
        self.password = password
        self.target_fqdn = target_fqdn
        self.auth_type = auth_type.upper()
        self.conn = None

    def connect(self):
        logger.debug(f"Attempting {self.auth_type} connection to {self.target_fqdn}.")
        if self.auth_type == "KERBEROS":
            return self._connect_kerberos()
        elif self.auth_type == "NTLM":
            return self._connect_ntlm()
        return None

    def _connect_kerberos(self):
        try:
            if not self.target_fqdn:
                logger.error("Target FQDN required for Kerberos connection but none provided.")
                return None
            
            tls_config = Tls(validate=ssl.CERT_NONE)
            
            server = Server(self.target_fqdn, 
                            port=636,
                            use_ssl=True,
                            tls=tls_config,
                            get_info=ALL
                        )
            
            self.conn = Connection(
                server, 
                user=self.username, 
                password=self.password, 
                authentication=SASL, 
                sasl_mechanism=GSSAPI, 
                auto_bind=True
            )
            
            logger.info(f"Successful Kerberos bind in {self.target_fqdn} for user: {self.username}")
            return self.conn
        
        except Exception as e:
            logger.error(f"Kerberos connection error in {self.target_fqdn}: {e}")
            return None

    def _connect_ntlm(self):
        try:
            if not self.target_fqdn:
                logger.error("Target FQDN/IP required for NTLM connection but none provided.")
                return None
                
            tls_config = Tls(validate=ssl.CERT_NONE)
            
            server = Server(self.target_fqdn, 
                            port=636,
                            use_ssl=True,
                            tls=tls_config,
                            get_info=ALL
                        )
            
            
            self.conn = Connection(
                server, 
                user=self.username, 
                password=self.password, 
                authentication=NTLM, 
                auto_bind=True
            )
            logger.info(f"Successful NTLM bind in {self.target_fqdn} for user: {self.username}")
            return self.conn
        except Exception as e:
            logger.error(f"NTLM connection error in {self.target_fqdn}: {e}")
            return None

    def disconnect(self):
        if self.conn:
            self.conn.unbind()
            logger.debug("LDAP connection cleanly unbound.")