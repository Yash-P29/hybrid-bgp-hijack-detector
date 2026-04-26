# Hybrid BGP Hijack Detection System

[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A sophisticated network security system that detects BGP (Border Gateway Protocol) routing anomalies and hijacking attempts using a consensus of three parallel detection engines.

## 🚀 Key Features

- **Hybrid Detection Engine**: Combines Rule-Based, Graph-Based, and ML-Based (Random Forest) detection.
- **Consensus Voting**: Reduces false positives by requiring majority agreement or high-priority rule triggers.
- **Interactive Visualization**: Generates a dynamic AS topology dashboard using Plotly.
- **Synthetic Data Generation**: Includes a simulator for testing various hijack scenarios (Origin Hijack, Path Hijack, Fake Prefix).
- **Comprehensive Metrics**: Outputs accuracy, precision, recall, and detailed classification reports.

## 🛠️ System Architecture

The system operates in a parallel pipeline:
1. **Data Loading**: Ingests raw BGP announcements or generates synthetic testing data.
2. **Feature Extraction**: Computes network metrics like AS path length, prefix frequency, and subprefix flags.
3. **Detection Layer**:
   - **Rule-Based**: Deterministic pattern matching.
   - **Graph-Based**: Topology-aware anomaly detection via NetworkX.
   - **ML-Based**: Statistical pattern recognition via Scikit-Learn.
4. **Fusion Layer**: Consolidates alerts into a final prediction.
5. **Output**: Generates CSV alerts and an interactive HTML dashboard.

## 📦 Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/Hybrid-BGP-Hijack-Detection-System.git
   cd "Hybrid BGP Hijack Detection System"
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## 🏃 Usage

Run the main detection pipeline:
```bash
python main.py
```

After execution:
- View alerts in `hybrid_detection_alerts.csv`.
- Open `bgp_topology_dashboard.html` in your browser to view the interactive network graph.

## 🛡️ Security & Privacy

This project is configured for safe public sharing:
- Sensitive files and large datasets are excluded via `.gitignore`.
- Synthetic data uses private IP ranges (`192.168.x.x`, `10.x.x.x`).
- Environment variable templates are provided in `.env.example`.

## 📜 License

Distributed under the MIT License. See `LICENSE` (if available) for more information.
