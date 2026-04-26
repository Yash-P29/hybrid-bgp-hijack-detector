import pandas as pd
from typing import Dict

class HybridEngine:
    def __init__(self, rule_detector, graph_detector, ml_detector):
        self.rule_detector = rule_detector
        self.graph_detector = graph_detector
        self.ml_detector = ml_detector

    def detect(self, df: pd.DataFrame, features_df: pd.DataFrame) -> pd.DataFrame:
        """
        Combines outputs from all three detection engines using majority voting or weighted logic.
        """
        results = df.copy()
        
        # Get individual predictions
        results['rule_alert'] = self.rule_detector.detect(features_df)
        results['graph_alert'] = self.graph_detector.detect(df)
        results['ml_alert'] = self.ml_detector.detect(features_df)
        
        # Hybrid logic: We flag as hijack if ANY two of the detectors trigger (Majority Voting)
        # Alternatively, we could weight Graph and ML more if they are highly reliable.
        results['hybrid_score'] = results['rule_alert'] + results['graph_alert'] + results['ml_alert']
        results['is_hijack_predicted'] = (results['hybrid_score'] >= 2).astype(int)
        
        # For demonstration context, if either Rule or Graph flags heavily, we might want to flag it immediately.
        # Let's say Rule is high precision, so if Rule triggers, it's definitely an anomaly.
        results['is_hijack_predicted'] = results.apply(
            lambda row: 1 if row['rule_alert'] == 1 or row['hybrid_score'] >= 2 else 0, axis=1
        )
        
        return results
