import streamlit as st
import os
from dotenv import load_dotenv

from backend.utils.logger import setup_logger
logger = setup_logger("FrontendUI")


def render_login_gate():
    """System Authentication"""
    load_dotenv()
    
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False
        st.session_state.logged_in_user = None

    if not st.session_state.authenticated:
        _, col2, _ = st.columns([1, 2, 1])
        with col2:
            st.markdown("<br><br>", unsafe_allow_html=True)
            st.title("PTRAD-Alpha Login")
            st.caption("Active Directory Remediation Platform")
            
            with st.form("login_gate"):
                user = st.text_input("Username", placeholder="User on AD")
                pwd = st.text_input("Password", type="password", placeholder="Password for user on AD")
                
                if st.form_submit_button("Authenticate", width='stretch'):
                    # validação contra o .env
                    if user == os.getenv("NORMAL_USER") and pwd == os.getenv("NORMAL_PASSWORD"):
                        st.session_state.authenticated = True
                        st.session_state.logged_in_user = user
                        logger.info(f"User '{user}' authenticated successfully.") 
                        st.rerun()
                    else:
                        st.error("Access Denied: Invalid User or Password for this Domain.")
                        logger.warning(f"Failed authentication attempt with username: '{user}'")
        
        
        st.stop()