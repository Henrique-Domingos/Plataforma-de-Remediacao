from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from ldap3 import Server, Connection, ALL, SUBTREE, ANONYMOUS
from backend.utils.logger import setup_logger

logger = setup_logger("UserScanner")

class UserScanner(BaseScanner):
    def __init__(self, target_fqdn, connection, base_dn):
        self.target_fqdn = target_fqdn
        self.conn = connection
        self.base_dn = base_dn

    def scan(self) -> list:
        logger.info(f"Starting User Audit and Anonymous Bind check on: {self.target_fqdn}")
        results = []
        
        # 1. ANONYMOUS BIND AND NULL SESSION CHECK
        try:
            logger.debug(f"Attempting anonymous bind to {self.target_fqdn}")
            server = Server(self.target_fqdn, get_info=ALL)
            anon_conn = Connection(server, authentication=ANONYMOUS)
            
            if anon_conn.bind():
                logger.warning(f"Anonymous bind ALLOWED on {self.target_fqdn}")
                can_enumerate = False
                entries_count = 0
                
                try:
                    logger.debug("Attempting to enumerate users anonymously.")
                    anon_conn.search(
                        search_base=self.base_dn, 
                        search_filter='(objectClass=user)', 
                        search_scope=SUBTREE, 
                        attributes=['sAMAccountName']
                    )
                    if len(anon_conn.entries) > 0:
                        can_enumerate = True
                        entries_count = len(anon_conn.entries)
                except Exception:
                    pass

                if can_enumerate:
                    logger.critical(f"Null Session: Anonymous user successfully extracted {entries_count} objects!")
                    results.append(ADMisconfiguration(
                        type="Null Session Allowed To List Users",
                        severity="Critical",
                        description="AD allows anonymous binds AND full enumeration of user accounts.",
                        affected_object=self.target_fqdn,
                        details=f"Extracted {entries_count} objects without credentials."
                    ).to_dict())
                else:
                    logger.info("Anonymous bind allowed, but enumeration is restricted.")
                    results.append(ADMisconfiguration(
                        type="LDAP Anonymous Bind Allowed",
                        severity="High",
                        description="AD allows anonymous binds, though full user enumeration is restricted.",
                        affected_object=self.target_fqdn,
                        details="An attacker can connect without credentials."
                    ).to_dict())
                    
                anon_conn.unbind()
            else:
                logger.info(f"Anonymous bind refused by {self.target_fqdn}. Safe.")
        except Exception as e:
            logger.error(f"Anonymous bind check failed: {e}")

        # 2. PRIVILEGED ACCOUNTS AUDIT
        try:
            logger.debug("Auditing accounts with adminCount=1.")
            self.conn.search(
                search_base=self.base_dn,
                search_filter='(&(objectCategory=person)(objectClass=user)(adminCount=1))',
                search_scope=SUBTREE,
                attributes=['sAMAccountName']
            )
            
            for entry in self.conn.entries:
                admin_user = str(entry.sAMAccountName)
                results.append(ADMisconfiguration(
                    type="Privileged Accounts Audit (adminCount=1)",
                    severity="Info",
                    description="Protected privileged account detected.",
                    affected_object=admin_user,
                    details="Verify if this account should legitimately hold admin privileges."
                ).to_dict())
                
        except Exception as e:
            logger.error(f"Privileged account audit failed: {e}")

        logger.info("User scan completed.")
        return results