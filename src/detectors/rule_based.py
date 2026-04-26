import pandas as pd

class RuleBasedDetector:
    def __init__(self, max_path_length: int = 7):
        self.max_path_length = max_path_length
        # Known legitimate prefix-origin pairs
        self.known_prefix_origins = {
            "192.168.1.0/24": 105,
            "10.0.0.0/8": 110,
            "172.16.0.0/12": 115,
            "203.0.113.0/24": 120,
            "198.51.100.0/24": 125,
            "8.8.8.0/24": 150
        }

    def detect(self, df: pd.DataFrame) -> pd.Series:
        """
        Applies rules to detect anomalies. Returns a Series of 1 (anomaly) or 0 (normal).
        """
        alerts = pd.Series(0, index=df.index)
        
        # Rule 1: AS Path Length is unusually long
        if 'as_path_length' in df.columns:
            alerts = alerts | (df['as_path_length'] > self.max_path_length).astype(int)
            
        # Rule 2: Unexpected Origin AS
        def check_origin(row):
            prefix = row['prefix']
            # If subprefix, try to match the supernet (simple string manipulation for simulation)
            base_prefix = prefix.split('/')[0]
            
            # Simple check if origin AS matches what we know
            for known_p, known_as in self.known_prefix_origins.items():
                if base_prefix in known_p and row['origin_as'] != known_as:
                    return 1 # Anomaly: Origin mismatch
            return 0
            
        origin_alerts = df.apply(check_origin, axis=1)
        alerts = alerts | origin_alerts
        
        # Rule 3: Detect extreme subprefixes (length > 24)
        if 'is_subprefix' in df.columns:
            alerts = alerts | df['is_subprefix']
            
        return alerts
