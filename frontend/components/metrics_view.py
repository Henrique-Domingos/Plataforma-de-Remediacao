import streamlit as st
import plotly.express as px
import pandas as pd

def render_dashboard_header(df: pd.DataFrame, logs_content: str):
    """Renderiza os KPIs, o Gráfico Circular e a janela de Logs."""
    
    # --- KPIs ---
    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total Findings", len(df))
    kpi2.metric("Critical Risks", len(df[df['severity'] == 'Critical']))
    kpi3.metric("Affected Hosts/Objects", df['affected_object'].nunique() if 'affected_object' in df.columns else 0)
    
    high_risks = len(df[df['severity'] == 'High'])
    kpi4.metric("High Risks", high_risks)

    st.markdown("<br>", unsafe_allow_html=True)
    
    # Gráfico e Logs
    c_left, c_right = st.columns([1, 2]) 
    
    with c_left:
        fig_pie = px.pie(
            df, names='severity', title='Risk Severity Breakdown', 
            color='severity', 
            color_discrete_map={
                'Critical': '#EF5350', # Vermelho
                'High': '#FFA726',     # Laranja claro
                'Medium': '#FFEE58',   # Amarelo luminoso
                'Low': '#66BB6A',      # Verde mais claro
                'Info': '#29B6F6'      # Azul claro/Cyan
            },
            template="plotly_dark", hole=0.4
        )
        
        fig_pie.update_layout(
            # Centrar o título do gráfico
            title=dict(
                text="Risk Severity Breakdown",
                x=0.5,
                xanchor='center',
            ), 
            
            # Remover margens invisíveis que empurram o gráfico
            margin=dict(t=50, b=50, l=0, r=0),
            
            # Colocar a legenda na horizontal e centrada no fundo
            legend=dict(
                orientation="h",
                yanchor="top",
                y=-0.1,       # Coloca a legenda logo abaixo do gráfico
                xanchor="center",
                x=0.5         # Centra a legenda horizontalmente
            )
        )
        
        st.plotly_chart(fig_pie, width='stretch', config={'displayModeBar': False})
    
    with c_right:
        col_title, col_btn = st.columns([4, 1])
        with col_title:
            st.markdown("<h4 style='margin-bottom: 0px;'>Logs</h4>", unsafe_allow_html=True)
        with col_btn:
            if st.button("Refresh Logs", width='stretch'):
                st.rerun()
                
        st.code(logs_content, language="log")