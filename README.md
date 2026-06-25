# PTRAD0602-DS-ALPHA: Plataforma de Scanning e Remediação Controlada para Active Directory

Plataforma de cibersegurança e automação DevSecOps desenvolvida sob especificações estratégicas para a Digital Skills Consulting. O sistema realiza auditorias a falhas críticas de configuração em florestas Active Directory on-premises (ex: Kerberoasting, AS-REP Roasting, cPassword exposto, ACLs permissivas) e aplica mitigações automatizadas sob autorização e aprovação prévia do operador através de um dashboard Streamlit, gerando salvaguardas (backups) automáticas para rollback imediato.

---

## Requisitos Prévios do Sistema

Antes de iniciar a instalação, certifique-se de que o servidor ou a estação de auditoria cumpre os seguintes pré-requisitos:

* **Sistema Operativo:** Windows 10 / 11 ou Windows Server 2016 / 2019 / 2022.
* **Interpretador:** Python 3.11 ou Python 3.12 (Garante compatibilidade de compilação com extensões C do pacote ldap3).
* **Ambiente de Rede:** Acessibilidade via portos TCP 389 (LDAP), 636 (LDAPS), 445 (SMB) e 5985 / 5986 (WinRM) para os Controladores de Domínio alvos.
* **Privilégios:** Direitos de Administrador Local (necessário para o registo do Serviço Windows e execução do script de deploy).

---

## Instalação Passo-a-Passo

O projeto possui um pipeline de deploy totalmente automatizado através do ficheiro utilitário deploy.bat. O script valida privilégios, limpa lixo de compilação cruzada, ergue o ambiente virtual isolado, sincroniza pacotes e configura a persistência de background nativa no Windows.

1. Faça o clone ou extraia o repositório para o diretório local de auditoria:
   cd C:\Users\ldapuser\Documents\PTRAD0602-DS-ALPHA\

2. Configure o seu ficheiro de ambiente de segurança .env na raiz do projeto (ver secção abaixo).

3. Execute o instalador automatizado com privilégios elevados:
   * Clique com o botão direito do rato no ficheiro deploy.bat.
   * Selecione "Executar como Administrador" (Run as Administrator).

4. Aguarde a conclusão do script. O frontend Streamlit será registado e inicializado como um serviço serpentina do sistema operativo (PTRAD_DS_ALPHA_Service) através do NSSM (Non-Sucking Service Manager).

---

## Configuração Estruturada do .env

Crie ou edite o ficheiro .env localizado estritamente na raiz do projeto. Este ficheiro centraliza os segredos e parâmetros operacionais do motor de scan. Abaixo encontra-se o template normativo preenchido com os dados do ambiente de laboratório:

DOMAIN_NAME=DSkillsTest.local
BASE_DN=DC=DSkillsTest,DC=local
NORMAL_USER=ldapuser
NORMAL_PASSWORD=SuaPasswordSeguraAqui
DC1_IP=10.1.9.211
DC2_IP=10.1.9.213
AUTH_METHOD=KERBEROS
ADMIN_USER=svc_ptrad_admin@DSkillsTest.local
ADMIN_PASSWORD=SuaPasswordAdminAqui
STREAMLIT_PORT=8501
STREAMLIT_ADDRESS=0.0.0.0
DB_PATH=results/outputs/vulnerabilities.db
WINRM_TRANSPORT=http
WINRM_READ_TIMEOUT_SEC=45
SMTP_SERVER=127.0.0.1
SMTP_PORT=25
ALERT_EMAIL_DEST=security_team@dskillstest.local

---

## Operação em Modo Estação de Auditoria (Jump Box / Workgroup)

Se a aplicação for instalada numa máquina que pertença à rede mas esteja fora do domínio (Modo Workgroup) conforme preconizado no plano de arquitetura[cite: 3], execute os seguintes passos obrigatórios na máquina local antes de disparar os scans:

1. **Resolução de Nomes DNS:** Defina estritamente o endereço IP do seu Controlador de Domínio Primário como o Servidor DNS Preferencial nas propriedades de rede IPv4 da sua máquina local.
2. **Habilitação de Confiança WinRM:** Abre uma consola PowerShell como Administrador e conceda permissões de transmissão de credenciais para redes locais executando:
   Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force
3. **Autenticação de Fallback:** O motor do LDAPConnectionManager comutará automaticamente a validação de Kerberos integrado para NTLM Explícito, utilizando o formato padronizado DOMÍNIO\Utilizador mapeado no seu .env.

---

## Resolução de Problemas Comuns (Troubleshooting)

### 1. Interface Web inacessível ou Erro de Ligação (Porta Ocupada)
* **Sintoma:** O browser falha ao carregar http://localhost:8501.
* **Causa:** Outro processo (ou uma instância antiga e perdida do Streamlit no terminal) está a prender a porta 8501.
* **Solução:** Abra uma consola CMD como Admin e corra "netstat -ano | findstr 8501" para descobrir o PID do processo culpado. Mate-o com "taskkill /F /PID <NÚMERO>" e reinicie o serviço do projeto através do Gestor de Serviços do Windows (services.msc).

### 2. O Scan de Patches / WinRM falha ou devolve listas vazias []
* **Sintoma:** Logs acusam erro de conexão ou subprocesso abortado no PatchScanner[cite: 1].
* **Causa:** O serviço WinRM (Windows Remote Management) está desativado no DC alvo ou a máquina local de auditoria não ativou a flag de TrustedHosts.
* **Solução:** No Domain Controller alvo, execute "winrm quickconfig" e valide o estado com "Get-Service WinRM". Certifique-se de que a password administrativa no .env não contém caracteres de escape complexos não sanitizados.

### 3. Falha no envio de e-mails de alerta crítico
* **Sintoma:** Logs registam "Alerter - ERROR - Error alerting: Server SMTP is offline."
* **Causa:** O servidor local de relay SMTP (porta 25) não está ativo ou bloqueia conexões anónimas.
* **Solução:** O software de auditoria continuará a funcionar e a salvar os relatórios em SQLite e JSON com sucesso. Para habilitar os e-mails, configure um servidor SMTP corporativo ou um servidor de testes local (ex: Papercut SMTP) na porta especificada no .env.

---

## FAQ: Perguntas Frequentes

**P: Como é garantida a segurança do Active Directory antes de um comando de correção automatizado?**  
**R:** O motor do projeto implementa um fluxo rigoroso de isolamento assíncrono (Threads paralelas) na UI[cite: 1]. Antes de invocar o método .fix() de qualquer remediador, o BackupManager extrai o estado atual dos objetos em disco de forma estrita[cite: 2]. No caso de objetos do AD, o repositório migrou para a exportação LDIF (LDAP Data Interchange Format), assegurando que o rollback fornece a reconstituição das propriedades binárias originais sem perda de integridade.

**P: Modifiquei o código do back-end ou mudei uma vista do Streamlit, como aplico as alterações?**  
**R:** Como a aplicação roda sob a tutela do Windows Service manager, já não precisa de levantar consolas. Basta abrir o services.msc (ou usar o PowerShell como Admin) e acionar um Restart no serviço PTRAD_DS_ALPHA_Service. O Windows irá recarregar as sub-árvores de módulos Python instantaneamente.

**P: Como posso verificar se o serviço está configurado para arrancar com o servidor?**  
**R:** O script deploy.bat força a propriedade SERVICE_AUTO_START do NSSM. Pode validar que o arranque está definido como "Automático" executando no PowerShell: "Get-Service PTRAD_DS_ALPHA_Service | Select-Object Name, StartType".

---

## Metodologia de Código e Conformidade

Todos os módulos de engenharia de software desenvolvidos no âmbito do PTRAD0602-DS-ALPHA seguem de forma estrita as diretrizes de qualidade estabelecidas:
* **Docstrings:** Documentação de classes, métodos e funções em conformidade integral com a PEP 257 (Multi-line docstrings e resumos descritivos claros).
* **Logs de Auditoria:** Rastreabilidade completa via setup_logger gravando traços operacionais em results/logs/ad_audit.log.