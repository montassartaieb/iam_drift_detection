import pandas as pd
import numpy as np
import json
import boto3
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.ensemble import IsolationForest
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler
import joblib
import os

class IAMDriftDetector:
    def __init__(self, endpoint_url='http://localhost:4566'):
        # Ensure we can connect even if env vars aren't set perfect for localstack
        self.iam = boto3.client('iam', endpoint_url=endpoint_url, region_name='us-east-1',
                                aws_access_key_id='test', aws_secret_access_key='test')
        self.models = {}

    def fetch_data(self):
        """Fetches all users and their attached policies to build a dataset."""
        try:
            users = self.iam.list_users()['Users']
        except Exception as e:
            print(f"Failed to list users: {e}")
            return pd.DataFrame()

        data = []

        for u in users:
            username = u['UserName']
            try:
                policies = self.iam.list_attached_user_policies(UserName=username)['AttachedPolicies']
            except Exception:
                policies = []
            
            # Aggregate policy details
            full_text = ""
            has_admin = 0
            has_star_resource = 0
            
            for p in policies:
                arn = p['PolicyArn']
                try:
                    version = self.iam.get_policy(PolicyArn=arn)['Policy']['DefaultVersionId']
                    doc = self.iam.get_policy_version(PolicyArn=arn, VersionId=version)['PolicyVersion']['Document']
                except Exception:
                    continue
                
                # Simplified flattening of JSON for ML
                statements = doc.get('Statement', [])
                if isinstance(statements, dict): statements = [statements]
                
                for stmt in statements:
                    effect = stmt.get('Effect', 'Allow')
                    actions = stmt.get('Action', [])
                    if isinstance(actions, str): actions = [actions]
                    resources = stmt.get('Resource', [])
                    if isinstance(resources, str): resources = [resources]
                    
                    # Create a "sentence" for this user
                    for act in actions:
                        full_text += f"{effect}_{act} "
                        if act == "*" or act == "*:*":
                            has_admin = 1

            data.append({
                "UserName": username,
                "PolicyText": full_text.strip() if full_text else "No_Policy", # handle empty
                "HasAdmin": has_admin
            })
            
        return pd.DataFrame(data)

    def process_features(self, df):
        if df.empty:
            return pd.DataFrame()

        # Bag of Words for Policy Actions
        # We handle case where text might be empty or rare
        vectorizer = CountVectorizer(max_features=20, stop_words=None)
        try:
            X_text = vectorizer.fit_transform(df['PolicyText']).toarray()
        except ValueError:
            # Handle empty vocabulary case
            X_text = np.zeros((len(df), 1))
        
        # Combine with manual features
        X_manual = df[['HasAdmin']].values
        
        X_combined = np.hstack((X_text, X_manual))
        
        # Scale
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_combined)
        
        # Store for reuse
        self.models['vectorizer'] = vectorizer
        self.models['scaler'] = scaler
        
        return X_scaled

    def train_models(self, df):
        if len(df) < 3:
            print("Not enough data to train clusters (need >3 samples).")
            return df
            
        X = self.process_features(df)
        
        # 1. Clustering (K-Means)
        # We assume 4 main roles (Dev, Audit, ReadOnly, PowerUser) + potential drift
        n_clusters = min(5, len(df))
        kmeans = KMeans(n_clusters=n_clusters, random_state=42)
        clusters = kmeans.fit_predict(X)
        self.models['kmeans'] = kmeans
        
        # 2. PCA for Viz
        pca = PCA(n_components=2)
        if X.shape[1] > 1:
            coords = pca.fit_transform(X)
        else:
            coords = np.zeros((len(df), 2)) # Fallback
            
        self.models['pca'] = pca
        
        # 3. Anomaly Detection (Isolation Forest)
        # Dynamic contamination: We estimate a small % of anomalies in large datasets
        # For 300 users, 20 anomalies = ~6%. But we have noise. Let's be looser. 12%.
        estimated_drift_rate = 0.12
        iso = IsolationForest(contamination=estimated_drift_rate, random_state=42)
        anomalies = iso.fit_predict(X) 
        
        self.models['isolation_forest'] = iso
        
        # Enrich DF
        df['Cluster'] = clusters
        df['PCA_x'] = coords[:,0]
        df['PCA_y'] = coords[:,1]
        df['Anomaly_Score'] = iso.decision_function(X) # lower is more anomalous
        df['Is_Anomaly'] = np.where(anomalies == -1, True, False)
        
        # Generate Explanations for Anomalies
        df['Drift_Reason'] = df.apply(lambda row: self.explain_drift(row, X, clusters, kmeans.cluster_centers_, df.columns), axis=1)
        
        return df

    def explain_drift(self, row, X, clusters_labels, cluster_centers, columns):
        if not row['Is_Anomaly']:
            return "Normal"
            
        # heuristic: check simple flags first
        reasons = []
        if row['HasAdmin'] == 1:
            reasons.append("Contains Full Admin Access (*)")
            
        # Check distance to assigned cluster (or nearest)
        # Note: 'clusters' in df might be -1 if we used DBSCAN, but here KMEANS always gives 0..K
        # For an anomaly, it still belongs to a cluster in KMeans logic, or we can check nearest.
        
        # In this simple version, let's just return the Admin flag if present, 
        # otherwise "Unusual Policy Combination"
        
        if not reasons:
            reasons.append("Unusual Policy Combination (Outlier)")
            
        return ", ".join(reasons)

    def save_results(self, df):
        df.to_csv("results.csv", index=False)
        joblib.dump(self.models, "models.pkl")
        print("Analysis complete. Saved results.csv and models.pkl")

if __name__ == "__main__":
    detector = IAMDriftDetector()
    print("Fetching data from LocalStack...")
    try:
        df = detector.fetch_data()
        if not df.empty:
            print(f"Got {len(df)} users. Training models...")
            df_enriched = detector.train_models(df)
            detector.save_results(df_enriched)
            print("Top Anomalies (lowest scores):")
            # Show top 5 anomalies
            print(df_enriched.sort_values(by='Anomaly_Score').head(5)[['UserName', 'Anomaly_Score', 'Is_Anomaly']])
        else:
            print("No users found. Please run localstack_manager.py to populate data.")
    except Exception as e:
        print(f"Error: {e}")
