import pandas as pd
import numpy as np
import networkx as nx
from typing import Tuple, List, Dict
import random
import time

class BGPDataLoader:
    def __init__(self, num_records: int = 1000, anomaly_rate: float = 0.05):
        self.num_records = num_records
        self.anomaly_rate = anomaly_rate
        self.known_prefixes = [
            "192.168.1.0/24", "10.0.0.0/8", "172.16.0.0/12", 
            "203.0.113.0/24", "198.51.100.0/24", "8.8.8.0/24"
        ]
        self.known_ases = list(range(100, 200)) # e.g., AS100 to AS199
        # Map some prefixes to legitimate origins
        self.legit_origins = {
            "192.168.1.0/24": 105,
            "10.0.0.0/8": 110,
            "172.16.0.0/12": 115,
            "203.0.113.0/24": 120,
            "198.51.100.0/24": 125,
            "8.8.8.0/24": 150
        }

    def generate_synthetic_data(self) -> pd.DataFrame:
        """
        Generates synthetic BGP announcements with a mix of normal and anomalous (hijack) events.
        """
        data = []
        start_time = int(time.time()) - (self.num_records * 10)
        
        for i in range(self.num_records):
            timestamp = start_time + (i * 10) # 10 seconds apart
            prefix = random.choice(self.known_prefixes)
            
            is_anomaly = random.random() < self.anomaly_rate
            
            if is_anomaly:
                anomaly_type = random.choice(['origin_hijack', 'path_hijack', 'fake_prefix'])
                
                if anomaly_type == 'origin_hijack':
                    # Announce a prefix with a fake origin AS
                    origin_as = random.choice([asn for asn in self.known_ases if asn != self.legit_origins.get(prefix)])
                    path_length = random.randint(2, 5)
                    as_path = self._generate_path(origin_as, path_length)
                
                elif anomaly_type == 'path_hijack':
                    # Extremely long or malformed path
                    origin_as = self.legit_origins.get(prefix, random.choice(self.known_ases))
                    path_length = random.randint(8, 15) # Suspiciously long
                    as_path = self._generate_path(origin_as, path_length)
                
                else: # fake_prefix
                    # Subprefix hijack or unknown prefix
                    prefix = f"{prefix.split('/')[0]}/{random.randint(25, 28)}"
                    origin_as = random.choice(self.known_ases)
                    path_length = random.randint(2, 6)
                    as_path = self._generate_path(origin_as, path_length)
                    
            else:
                # Normal announcement
                origin_as = self.legit_origins.get(prefix, random.choice(self.known_ases))
                path_length = random.randint(2, 5) # Normal length
                as_path = self._generate_path(origin_as, path_length)
            
            data.append({
                'timestamp': timestamp,
                'prefix': prefix,
                'origin_as': origin_as,
                'as_path': " ".join(map(str, as_path)),
                'is_hijack': int(is_anomaly) # Ground truth for evaluation
            })
            
        return pd.DataFrame(data)
        
    def _generate_path(self, origin_as: int, length: int) -> List[int]:
        path = [origin_as]
        current = origin_as
        for _ in range(length - 1):
            next_hop = random.choice(self.known_ases)
            while next_hop == current: # Avoid immediate loops in simple generation
                next_hop = random.choice(self.known_ases)
            path.append(next_hop)
            current = next_hop
        return path[::-1] # standard representation is [peer, ..., origin]

if __name__ == "__main__":
    loader = BGPDataLoader()
    df = loader.generate_synthetic_data()
    print(f"Generated {len(df)} records. Anomalies: {df['is_hijack'].sum()}")
    print(df.head())