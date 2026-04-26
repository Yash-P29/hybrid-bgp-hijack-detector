import pandas as pd
import numpy as np

class FeatureExtractor:
    def __init__(self):
        pass

    def extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extracts relevant numerical features from BGP announcements for Rule-based and ML models.
        """
        # Copy to avoid modifying original
        features = df.copy()
        
        # 1. AS Path Length
        features['as_path_length'] = features['as_path'].apply(lambda x: len(str(x).split()))
        
        # 2. Prefix Frequency (how often this prefix is announced in the dataset)
        prefix_counts = features['prefix'].value_counts().to_dict()
        features['prefix_freq'] = features['prefix'].map(prefix_counts)
        
        # 3. New Origin AS (Binary feature: whether the origin AS changes frequently)
        # We will create a feature calculating the number of unique origins a prefix has seen
        prefix_origins = features.groupby('prefix')['origin_as'].nunique().to_dict()
        features['unique_origins_for_prefix'] = features['prefix'].map(prefix_origins)
        
        # 4. Is Subprefix (approximated logically: if prefix length > 24 for IPv4, highly suspicious in some contexts)
        features['prefix_len'] = features['prefix'].apply(lambda x: int(x.split('/')[1]) if '/' in str(x) else 0)
        features['is_subprefix'] = (features['prefix_len'] > 24).astype(int)
        
        # 5. Graph based features (To be enriched by Graph Engine later, 
        # but we can do a simple distinct AS count in path here)
        features['unique_ases_in_path'] = features['as_path'].apply(lambda x: len(set(str(x).split())))
        
        return features

if __name__ == "__main__":
    # Test feature extraction
    from data_loader import BGPDataLoader
    loader = BGPDataLoader(num_records=10)
    df = loader.generate_synthetic_data()
    extractor = FeatureExtractor()
    features_df = extractor.extract_features(df)
    print("Features extracted successfully.")
    print(features_df[['prefix', 'as_path_length', 'unique_origins_for_prefix', 'is_subprefix']].head())
