import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import numpy as np

class MLBasedDetector:
    def __init__(self):
        self.clf = RandomForestClassifier(n_estimators=100, random_state=42)
        self.prefix_encoder = LabelEncoder()
        self.is_trained = False
        
        # Features used for ML
        self.feature_cols = [
            'as_path_length', 'prefix_freq', 'unique_origins_for_prefix', 
            'is_subprefix', 'unique_ases_in_path'
        ]

    def _prepare_features(self, df: pd.DataFrame, training: bool = False) -> pd.DataFrame:
        """
        Prepares and encodes features for the ML model.
        """
        # Ensure numeric types
        X = df[self.feature_cols].copy()
        
        if training:
            self.prefix_encoder.fit(df['prefix'])
            
        # Handle unseen prefixes during test
        def safe_transform(val):
            if val in self.prefix_encoder.classes_:
                return self.prefix_encoder.transform([val])[0]
            return -1
            
        X['prefix_encoded'] = df['prefix'].apply(safe_transform)
        
        # Origin AS is numeric but categorical in nature
        X['origin_as'] = df['origin_as']
        
        return X.fillna(0) # Handles any NaNs

    def train(self, df: pd.DataFrame, labels: pd.Series):
        """
        Trains the Random Forest classifier.
        """
        X = self._prepare_features(df, training=True)
        self.clf.fit(X, labels)
        self.is_trained = True
        print("ML model training complete.")

    def detect(self, df: pd.DataFrame) -> pd.Series:
        """
        Predicts anomalies. Returns 1 for anomaly, 0 for normal.
        """
        if not self.is_trained:
            raise ValueError("ML model is not trained yet. Call train() first.")
            
        X = self._prepare_features(df, training=False)
        preds = self.clf.predict(X)
        
        # Also could return probabilities: self.clf.predict_proba(X)[:, 1]
        return pd.Series(preds, index=df.index)
