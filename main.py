import os
import pandas as pd
from sklearn.metrics import classification_report, accuracy_score
import logging

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

from src.data_loader import BGPDataLoader
from src.features import FeatureExtractor
from src.detectors.rule_based import RuleBasedDetector
from src.detectors.graph_based import GraphBasedDetector
from src.detectors.ml_based import MLBasedDetector
from src.hybrid_engine import HybridEngine
from src.visualization import GraphVisualizer

def main():
    logging.info("Initializing Hybrid BGP Hijack Detection System...")
    
    # 1. Data Generation / Loading
    logging.info("Generating synthetic BGP data...")
    loader = BGPDataLoader(num_records=1500, anomaly_rate=0.05)
    df_raw = loader.generate_synthetic_data()
    # Assuming first 1000 records are normal and clean to build graph
    df_baseline = df_raw.iloc[:1000].copy()
    # Force baseline to have no hijacks for clean graph building (simplified)
    df_baseline = df_baseline[df_baseline['is_hijack'] == 0] 
    
    df_stream = df_raw.iloc[1000:].reset_index(drop=True)
    logging.info(f"Generated {len(df_stream)} test records with {df_stream['is_hijack'].sum()} anomalies.")
    
    # 2. Feature Extraction
    logging.info("Extracting features...")
    extractor = FeatureExtractor()
    features_stream = extractor.extract_features(df_stream)
    
    # 3. Initialize Detectors
    logging.info("Initializing detection engines...")
    rule_detector = RuleBasedDetector()
    graph_detector = GraphBasedDetector()
    ml_detector = MLBasedDetector()
    
    # 4. Train Graph and ML models
    logging.info("Training Graph and ML models on baseline data...")
    # Graph Baseline
    graph_detector.build_topology(df_baseline)
    
    # ML Baseline
    # We train ML on a mix of normal and anomalous so it learns to classify.
    # In reality, this would be a historical labeled dataset.
    df_ml_train = df_raw.iloc[:1000].copy() # use raw so it has anomalies for ML to learn
    features_train = extractor.extract_features(df_ml_train)
    ml_detector.train(features_train, df_ml_train['is_hijack'])
    
    # 5. Hybrid Engine Detection
    logging.info("Running parallel detection engines via Hybrid Engine...")
    hybrid_engine = HybridEngine(rule_detector, graph_detector, ml_detector)
    results = hybrid_engine.detect(df_stream, features_stream)
    
    # 6. Evaluation metrics
    logging.info("Evaluating detection performance...")
    y_true = df_stream['is_hijack']
    y_pred = results['is_hijack_predicted']
    
    print("\n--- Detection Results ---")
    print(f"Accuracy: {accuracy_score(y_true, y_pred):.2f}")
    print("\nClassification Report:")
    print(classification_report(y_true, y_pred))
    
    # Save results to review
    results.to_csv("hybrid_detection_alerts.csv", index=False)
    logging.info("Alerts saved to hybrid_detection_alerts.csv")
    
    # 7. Visualization
    logging.info("Generating AS Topology Visualization Dashboard...")
    # Add new unseen nodes/edges from stream so they appear in Graph
    graph_detector.build_topology(df_stream) 
    
    visualizer = GraphVisualizer(graph_detector.get_graph(), results)
    visualizer.plot_topology("bgp_topology_dashboard.html")
    logging.info("Pipeline complete! Open 'bgp_topology_dashboard.html' in your browser to view the topology.")

if __name__ == "__main__":
    main()