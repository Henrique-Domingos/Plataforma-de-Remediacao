import sys
import os
import streamlit as st

# Configuração estável do path para imports absolutos do ecossistema PTRAD
root_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if root_path not in sys.path:
    sys.path.append(root_path)

# Importação dos componentes isolados respeitando o SoC
from frontend.components.auth_view import render_login_gate
from frontend.components.layout import init_styles, render_sidebar
from frontend.views.dashboard_views import page_open, page_risks, page_history

def main():
    # Inicialização do router nativo oculta o menu padrão da barra lateral
    pg = st.navigation([page_open, page_risks, page_history], position="hidden")
    
    st.set_page_config(
        page_title="PTRAD-Alpha", 
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Execução das preocupações de moldura da aplicação
    init_styles()
    render_login_gate() 
    render_sidebar()
    
    # Dispara e desenha dinamicamente a vista ativa (a navegação em abas chama-se lá dentro)
    pg.run()

if __name__ == "__main__":
    main()