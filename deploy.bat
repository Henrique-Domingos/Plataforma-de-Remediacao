@echo off
cd /d "%~dp0"
:: =====================================================================
:: PTRAD0602-DS-ALPHA - SCRIPT DE DEPLOY AUTOMATIZADO (CORRIGIDO)
:: =====================================================================

title PTRAD0602-DS-ALPHA Deployment Utility
setlocal enabledelayedexpansion

echo [*] A iniciar o pipeline de instalacao automatica: PTRAD0602-DS-ALPHA...

:: 1. VERIFICAÇÃO DE PRÉ-REQUISITOS: Privilégios Administrativos
echo [*] Passo 1: A validar privilegios de execucao...
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] ERRO FATAL: Este script precisa de ser executado como Administrador.
    echo [!] Clique com o botao direito no deploy.bat e selecione 'Executar como Administrador'.
    pause
    exit /b 1
)
echo [+] Privilegios administrativos confirmados.

:: 2. VERIFICAÇÃO DE PRÉ-REQUISITOS: Python e Limpeza de Cache
echo [*] Passo 2: A verificar binario do Python e a limpar lixo de cache...
where python >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] ERRO FATAL: O Python nao foi detetado no PATH do sistema.
    echo [!] Certifique-se de que instalou o Python e marcou 'Add Python to PATH'.
    pause
    exit /b 1
)

:: Detetar a versao ativa para auditoria do deploy
for /f "tokens=2" %%I in ('python --version 2^>^&1') do set PY_VERSION=%%I
echo [+] Python detetado: Versao %PY_VERSION%

:: CORREÇÃO DO ERRO A: Purga estrita de lixo pycache de versoes cruzadas (3.12 vs 3.14)
echo [*] A limpar ficheiros __pycache__ antigos para evitar colisoes de compilacao...
for /r %%x in (__pycache__) do (
    if exist "%%x" (
        rmdir /s /q "%%x" >nul 2>&1
    )
)
if exist .coverage del /f /q .coverage >nul 2>&1
echo [+] Cache de ambiente higienizada com sucesso.

:: 3. CRIAÇÃO DO VIRTUAL ENVIRONMENT (VENV)
echo [*] Passo 3: A criar o ambiente virtual isolado (virtualenv)...
if exist venv (
    echo [!] Aviso: Pasta 'venv' pre-existente detetada. A remover estado anterior...
    rmdir /s /q venv
)

python -m venv venv
if %errorLevel% neq 0 (
    echo [!] ERRO FATAL: Falha interna ao construir o virtualenv.
    pause
    exit /b 1
)
echo [+] Virtualenv 'venv' estruturado e isolado.

:: 4. INSTALAÇÃO DE DEPENDÊNCIAS (REQUIREMENTS.TXT)
echo [*] Passo 4: A instalar dependencias via pip em modo silencioso...
call venv\Scripts\activate.bat
python -m pip install --upgrade pip --quiet

if not exist requirements.txt (
    echo [!] ERRO FATAL: O ficheiro 'requirements.txt' nao foi encontrado na raiz.
    pause
    exit /b 1
)

pip install -r requirements.txt
if %errorLevel% neq 0 (
    echo [!] ERRO FATAL: Falha na compilacao das dependencias. Verifique o acesso à Internet.
    pause
    exit /b 1
)
echo [+] Todas as dependencias do requirements.txt foram sincronizadas.

:: 5. PREPARAÇÃO DO ENGINE DO SERVIÇO (NSSM)
echo [*] Passo 5: A validar infraestrutura do Gestor de Servicos Windows...
set "TOOLS_DIR=%CD%\tools"
set "NSSM_EXE=%TOOLS_DIR%\nssm.exe"

if not exist "%TOOLS_DIR%" mkdir "%TOOLS_DIR%"

if not exist "%NSSM_EXE%" (
    echo [*] Binario do NSSM em falta. A descarregar payload estavel de forma autonoma...
    powershell -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://nssm.cc/release/nssm-2.24.zip' -OutFile '%TOOLS_DIR%\nssm.zip'"
    
    echo [*] A extrair binario...
    powershell -Command "Expand-Archive -Path '%TOOLS_DIR%\nssm.zip' -DestinationPath '%TOOLS_DIR%\extracted' -Force"
    
    :: Mover o executavel nativo x64 para a pasta de ferramentas
    copy "%TOOLS_DIR%\extracted\nssm-2.24\win64\nssm.exe" "%NSSM_EXE%" >nul
    
    :: Limpeza de ficheiros temporarios
    del "%TOOLS_DIR%\nssm.zip"
    rmdir /s /q "%TOOLS_DIR%\extracted"
)
echo [+] NSSM Service Engine mapeado com sucesso.

:: 6. CONFIGURAÇÃO COMO SERVIÇO WINDOWS NATIVO
echo [*] Passo 6: A registar a aplicacao PTRAD0602 como Servico Windows...
set "SERVICE_NAME=PTRAD_DS_ALPHA_Service"

:: Limpar instalacoes antigas do servico para evitar conflitos de estado
"%NSSM_EXE%" stop %SERVICE_NAME% >nul 2>&1
"%NSSM_EXE%" remove %SERVICE_NAME% confirm >nul 2>&1

:: Injetar os parametros corretos de execucao do Streamlit
:: CORREÇÃO DO ERRO B: Forçar caminhos absolutos e contexto de diretorio de trabalho
"%NSSM_EXE%" install %SERVICE_NAME% "%CD%\venv\Scripts\streamlit.exe" "run frontend/app.py --server.port=8501 --server.address=0.0.0.0 --global.developmentMode=false"
"%NSSM_EXE%" set %SERVICE_NAME% AppDirectory "%CD%"
"%NSSM_EXE%" set %SERVICE_NAME% Description "PTRAD0602 Active Directory Pentesting and Automatic Remediation Engine - Digital Skills"
"%NSSM_EXE%" set %SERVICE_NAME% Start SERVICE_AUTO_START

:: Configurar diretorias de output e logs do servico antes de iniciar
if not exist results\logs mkdir results\logs
if not exist results\outputs mkdir results\outputs
"%NSSM_EXE%" set %SERVICE_NAME% AppStdout "%CD%\results\logs\service_stdout.log"
"%NSSM_EXE%" set %SERVICE_NAME% AppStderr "%CD%\results\logs\service_stderr.log"

echo [*] A iniciar o Servico Windows: %SERVICE_NAME%...
"%NSSM_EXE%" start %SERVICE_NAME%

if %errorLevel% equ 0 (
    echo =====================================================================
    echo [+] SUCESSO: O deploy do PTRAD0602-DS-ALPHA foi concluido!
    echo [+] O painel web esta a correr como um Servico Windows persistente.
    echo [+] URL Local: http://localhost:8501
    echo [+] Ficheiro de Logs do Servico: results\logs\service_stderr.log
    echo =====================================================================
) else (
    echo [!] ERRO CRITICO: O servico foi registado mas nao conseguiu arrancar.
)

call venv\Scripts\deactivate.bat
pause
exit /b 0