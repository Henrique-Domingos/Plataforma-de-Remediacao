from ms_active_directory import ADDomain
from urllib.parse import urlparse
from backend.utils.logger import setup_logger

logger = setup_logger("DomainUtils")

class DomainUtils:
    def __init__(self, domain_name, fallback_ip=None):
        """
        Gere a resolução de FQDNs e IPs dos Domain Controllers
        Usa ms_active_directory com fallback para IP estático.
        """
        self.domain_name = domain_name
        self.fallback_ip = fallback_ip
        self.ad_domain = None
        
        try:
            logger.debug(f"Trying to discover DCs for domain '{domain_name}'...")
            self.ad_domain = ADDomain(self.domain_name)
        except Exception as e:
            logger.warning(f"Native resolution failed for {domain_name}: {e}. Using Fallback IP.")

    def _extract_hostname(self, uri: str) -> str:
        """Extrai apenas o hostname limpo, removendo esquemas (://) e portas (:88)."""
        try:
            if "://" in uri:
                # Fica apenas com a parte depois das barras (ex: DC01.DSkillsTest.local:88)
                address_part = uri.split("://")[1]
            else:
                address_part = uri
                
            # Corta a porta se ela existir e remove barras perdidas
            hostname = address_part.split(":")[0].strip("/")
            return hostname
            
        except Exception as e:
            logger.error(f"Error cleaning '{uri}': {e}")
            return uri

    def get_all_dc_fqdns(self):
        """Devolve uma lista de todos os FQDNs formatados e prontos a usar"""
        fqdns = []
        if self.ad_domain:
            try:
                # Vamos buscar as URIs e extrair os nomes limpos
                uris = self.ad_domain.get_kerberos_uris() or self.ad_domain.get_ldap_uris()
                for uri in uris:
                    hostname = self._extract_hostname(uri)
                    if hostname and hostname not in fqdns:
                        fqdns.append(hostname)
                
                if fqdns:
                    return fqdns
            except Exception as e:
                logger.error(f"Error extracting FQDN's: {e}")
        
        # A via de emergência (Fallback) caso o ADDomain falhe
        if self.fallback_ip:
            logger.warning(f"Using Fallback IP ({self.fallback_ip}).")
            return [self.fallback_ip]
            
        return []

    def get_primary_dc_fqdn(self):
        """Devolve apenas o primeiro FQDN (para usar no WinRM/Patches)"""
        fqdns = self.get_all_dc_fqdns()
        if fqdns:
            logger.info(f"Primary DC selected: {fqdns[0]}")
            return fqdns[0]
        
        logger.critical("No FQDN nor Fallback IP available. Scanners will fail.")
        return None