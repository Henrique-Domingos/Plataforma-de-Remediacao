import os
from dotenv import load_dotenv

# Importamos a classe DomainUtils para resolver FQDNs no arranque
from backend.utils.DNS import DomainUtils
from backend.utils.logger import setup_logger

logger = setup_logger("Config")

if not load_dotenv():
    logger.warning("Error loading .env file. Using system environment variables.")

# Variáveis base do .env
DOMAIN_NAME = os.getenv('DOMAIN_NAME')
BASE_DN = os.getenv('BASE_DN')
DC1_IP = os.getenv('DC1_IP')

NORMAL_USER = os.getenv('NORMAL_USER')
NORMAL_PASSWORD = os.getenv('NORMAL_PASSWORD')

ADMIN_USER = os.getenv('ADMIN_USER')
ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD')

AUTH_METHOD = os.getenv('AUTH_METHOD', 'NTLM').upper()

# Validação crítica inicial
if not all([DOMAIN_NAME, NORMAL_PASSWORD, NORMAL_USER]):
    logger.critical("Critical AD variables missing in environment configuration!")

# --- Resolução Dinâmica de FQDNs ---
# Instanciamos o utilitário com os dados do .env
dns_resolver = DomainUtils(DOMAIN_NAME, fallback_ip=DC1_IP)

# Resolvemos o FQDN principal (DC1_FQDN) e a lista completa
# Se o DNS falhar, o método get_primary_dc_fqdn() devolverá o DC1_IP como fallback
DC1_FQDN = dns_resolver.get_primary_dc_fqdn()
ALL_DCS_FQDN = dns_resolver.get_all_dc_fqdns()

if DC1_FQDN == DC1_IP:
    logger.warning(f"Could not resolve FQDN for {DOMAIN_NAME}. Using IP {DC1_IP} as fallback (WinRM may fail Kerberos).")
else:
    logger.info(f"Primary DC Resolved: {DC1_FQDN}")

# --- Constantes de Identidade ---
UPN_USER = f"{NORMAL_USER}@{DOMAIN_NAME}"
NETBIOS_USER = f"{DOMAIN_NAME.split('.')[0]}\\{NORMAL_USER}" if DOMAIN_NAME else ""

DB_PATH = os.path.join("results","outputs","vulnerabilities.db")