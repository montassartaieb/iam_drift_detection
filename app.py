import streamlit as st
import pandas as pd
import plotly.express as px
import os
import time
import subprocess

st.set_page_config(page_title="IAM Drift Detection", layout="wide")

st.title("☁️ Cloud IAM Drift Detection & Anomaly System")
st.markdown("### Powered by LocalStack & Unsupervised Machine Learning")

# Sidebar controls
st.sidebar.header("Control Panel")
if st.sidebar.button("Run Data Generation (LocalStack)"):
    with st.spinner("Generating Users in LocalStack..."):
        subprocess.run(["python", "localstack_manager.py"])
    st.success("Data Generation Complete!")

if st.sidebar.button("Run ML Analysis"):
    with st.spinner("Training Models & Detecting Drift..."):
        subprocess.run(["python", "drift_detector.py"])
    st.success("Analysis Complete!")

# Load Results
RESULTS_FILE = "results.csv"

if os.path.exists(RESULTS_FILE):
    df = pd.read_csv(RESULTS_FILE)
    
    # Top Stats
    col1, col2, col3 = st.columns(3)
    col1.metric("Total Users Monitored", len(df))
    drift_count = df['Is_Anomaly'].sum()
    col2.metric("Drift/Anomalies Detected", int(drift_count), delta_color="inverse")
    
    # Cluster Visualization
    st.subheader("User Behavior Clusters (PCA)")
    
    # Create prettier labels
    df['Status'] = df.apply(lambda x: '🔴 ANOMALY' if x['Is_Anomaly'] else f'Cluster {int(x["Cluster"])}', axis=1)
    
    col_viz, col_stats = st.columns([3, 1])
    
    with col_viz:
        fig = px.scatter(df, x='PCA_x', y='PCA_y', 
                        color='Status', 
                        hover_data=['UserName', 'PolicyText', 'Anomaly_Score', 'Drift_Reason'],
                        title="IAM User Clusters & Outliers",
                        color_discrete_map={'🔴 ANOMALY': 'red', 'Cluster 0': 'blue', 'Cluster 1': 'green', 'Cluster 2': 'orange'})
        st.plotly_chart(fig, use_container_width=True)

    with col_stats:
        st.write("### Role Distribution")
        # Estimate Role Names from Clusters (heuristic)
        # In a real app we'd inspect the centroids. Here we just show the breakdown.
        counts = df['Status'].value_counts()
        st.write(counts)
        fig_pie = px.pie(names=counts.index, values=counts.values, hole=0.4)
        fig_pie.update_layout(showlegend=False, margin=dict(t=0, b=0, l=0, r=0))
        st.plotly_chart(fig_pie, use_container_width=True)
    
    # Drill Down
    st.markdown("---")
    st.subheader("🚨 Detected Anomalies")
    anomalies = df[df['Is_Anomaly'] == True].sort_values(by="Anomaly_Score")
    
    if not anomalies.empty:
        st.dataframe(anomalies[['UserName', 'Drift_Reason', 'Anomaly_Score', 'PolicyText']], use_container_width=True)
        st.error(f"WARNING: {len(anomalies)} unauthorized or irregular configurations detected.")
        
        # Comparison View
        st.subheader("🔍 Deep Dive: Anomaly vs Baseline")
        selected_anomaly = st.selectbox("Select Anomaly to Inspect", anomalies['UserName'])
        
        col_anom, col_base = st.columns(2)
        with col_anom:
            st.markdown(f"**{selected_anomaly} (Anomaly)**")
            u_row = df[df['UserName'] == selected_anomaly].iloc[0]
            st.json({
                "Score": u_row['Anomaly_Score'],
                "Reason": u_row['Drift_Reason'],
                "Policy": u_row['PolicyText']
            })
            
        with col_base:
            # Find a normal user from the nearest cluster (or just Cluster 0 for simplicity)
            # In a real app, calculate nearest neighbor.
            st.markdown(f"**Reference 'Normal' User (Cluster {int(u_row['Cluster'])})**")
            cluster_id = u_row['Cluster']
            normal_users = df[(df['Cluster'] == cluster_id) & (df['Is_Anomaly'] == False)]
            if not normal_users.empty:
                ref_user = normal_users.iloc[0]
                st.json({
                    "UserName": ref_user['UserName'],
                    "Policy": ref_user['PolicyText']
                })
            else:
                st.warning("No normal users found in this cluster (Rare cluster).")

    else:
        st.success("No anomalies detected. System is compliant.")
        
    # Raw Data
    with st.expander("View Full User Registry"):
        st.dataframe(df)
        
else:
    st.info("No analysis results found. Please Click 'Run Data Generation' then 'Run ML Analysis' in the sidebar.")
    
st.markdown("---")
st.caption("Drift Detector Prototype | LocalStack | Scikit-Learn")
