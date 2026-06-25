import smtplib
from email.message import EmailMessage
from backend.utils.logger import setup_logger

logger = setup_logger("Alerter")

def email_critical_alerts(vulnerabilidades_criticas):
    """
    Gera e envia um alerta consolidado para vulnerabilidades de severidade 'Critical'.
    Usa um servidor SMTP local para garantir o isolamento do ambiente de laboratório.
    """
    if not vulnerabilidades_criticas:
        return

    num_criticos = len(vulnerabilidades_criticas)
    
    msg = EmailMessage()
    msg['Subject'] = f"[CRITICAL] PTRAD0602-DS-Alpha: {num_criticos} misconfigurations found!"
    msg['From'] = "alertas-sec@localhost"
    msg['To'] = "admin-lab@localhost"

    # Construção do corpo do e-mail
    corpo_mensagem = f"Security Reminder  - AD SCAN\n"
    corpo_mensagem += "-" * 40 + "\n"
    corpo_mensagem += f"Found {num_criticos} critical misconfigurations that requires human intervention:\n\n"

    for vuln in vulnerabilidades_criticas:
        tipo = vuln.get('type', 'Unknown Vulnerability')
        alvo = vuln.get('affected_object', 'N/A')
        detalhes = vuln.get('details', 'No additional details provided.')
        
        corpo_mensagem += f"{tipo}\n"
        corpo_mensagem += f"Target: {alvo}\n"
        corpo_mensagem += f"Details: {detalhes}\n\n"

    corpo_mensagem += "-" * 40 + "\n"
    msg.set_content(corpo_mensagem)

    
    try:
        with smtplib.SMTP('127.0.0.1', 1025) as server:
            server.send_message(msg)
            logger.info(f"Security email sent notification about ({num_criticos} critical items).")
    except ConnectionRefusedError:
        logger.error("Error alerting: Server SMTP is offline.")