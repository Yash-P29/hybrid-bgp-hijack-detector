# Hybrid BGP Hijack Detection System - Detailed Documentation

## Table of Contents
1. [Project Overview](#project-overview)
2. [System Architecture](#system-architecture)
3. [Component Details](#component-details)
4. [Data Flow](#data-flow)
5. [Detection Engines](#detection-engines)
6. [How It Works](#how-it-works)
7. [Dependencies](#dependencies)
8. [Running the System](#running-the-system)

---

## Project Overview

The **Hybrid BGP Hijack Detection System** is a sophisticated network security tool designed to detect BGP (Border Gateway Protocol) routing anomalies and hijacking attempts. Unlike single-detection approaches, this system combines **three complementary detection engines** that work in parallel:

- **Rule-Based Detection**: Fast, explainable, pattern-matching approach
- **Graph-Based Detection**: Topology-aware anomaly detection using network graph analysis
- **Machine Learning Detection**: Learns complex patterns from training data using RandomForest

The system uses **consensus voting** to make final predictions: an announcement is flagged as a hijack if either the rule-based detector triggers (high confidence) OR at least 2 out of 3 detectors agree (majority vote).

### Key Features
✅ Synthetic BGP data generation for testing  
✅ Three independent detection methods for robust anomaly detection  
✅ Consensus voting mechanism to reduce false positives  
✅ Interactive visualization dashboard (Plotly)  
✅ Comprehensive evaluation metrics (accuracy, precision, recall)  
✅ Scalable architecture for real BGP data integration  

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    HYBRID BGP DETECTION SYSTEM                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  INPUT LAYER                                             │  │
│  │  ├─ BGP Data Loader: Generates synthetic announcements  │  │
│  │  └─ Feature Extractor: Computes 5 key features          │  │
│  └──────────────────────────────────────────────────────────┘  │
│                            ↓                                    │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  DETECTION LAYER (3 Parallel Engines)                    │  │
│  │  ├─ Rule-Based Detector (fast, deterministic)            │  │
│  │  ├─ Graph-Based Detector (topology-aware)                │  │
│  │  └─ ML-Based Detector (learned patterns)                 │  │
│  └──────────────────────────────────────────────────────────┘  │
│                            ↓                                    │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  FUSION LAYER                                            │  │
│  │  └─ Hybrid Engine: Consensus voting & decision logic     │  │
│  └──────────────────────────────────────────────────────────┘  │
│                            ↓                                    │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  OUTPUT LAYER                                            │  │
│  │  ├─ CSV Alerts: hybrid_detection_alerts.csv              │  │
│  │  └─ Dashboard: bgp_topology_dashboard.html               │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Component Details

### 1. BGP Data Loader (`src/data_loader.py`)

**Purpose**: Generates synthetic BGP announcements for system testing.

**Key Parameters**:
- `num_records`: Total announcements to generate (default: 1500)
- `anomaly_rate`: Percentage of hijack events (default: 5%)

**Output DataFrame Columns**:
```
timestamp     : Unix timestamp of the announcement
prefix        : IP prefix being announced (e.g., "192.168.1.0/24")
origin_as     : Autonomous System originating the prefix
as_path       : Sequence of ASes from origin to peer (e.g., "105 110 115 120")
is_hijack     : Ground truth label (0=normal, 1=hijack)
```

**Attack Types Simulated**:

| Attack Type | Description | Detection Goal |
|-------------|-------------|-----------------|
| **Origin Hijack** | Announces a legitimate prefix with a fake origin AS | Verify claimed origin matches known records |
| **Path Hijack** | Creates suspiciously long AS paths (8-15 hops) | Detect abnormal path length |
| **Fake Prefix** | Announces unauthorized subprefixes (e.g., /28 from /24) | Identify overly specific prefixes |

**Example Data Generation Code**:
```python
loader = BGPDataLoader(num_records=1500, anomaly_rate=0.05)
df = loader.generate_synthetic_data()
# Result: DataFrame with 1500 rows, ~75 hijacks (5%)
```

---

### 2. Feature Extractor (`src/features.py`)

**Purpose**: Converts raw BGP announcements into machine-readable features.

**Extracted Features**:

1. **as_path_length**: Number of hops in the routing path
   - Normal: 2-5 hops
   - Suspicious: 8+ hops
   - Feature Type: Numerical

2. **prefix_freq**: How often this prefix appears in the dataset
   - High frequency → Established route
   - Low frequency → New/suspicious route
   - Feature Type: Numerical

3. **unique_origins_for_prefix**: How many different origin ASes claim the same prefix
   - Should be 1 (or very few) for legitimate prefixes
   - Multiple origins = Possible hijack
   - Feature Type: Numerical

4. **is_subprefix**: Binary flag for overly specific prefixes
   - IPv4 prefix > /24 is suspicious in many contexts
   - Feature Type: Binary (0 or 1)

5. **unique_ases_in_path**: Distinct ASes in the routing path
   - Detects path with loops or unusual patterns
   - Feature Type: Numerical

**Feature Matrix Output**:
```
     prefix              as_path_length  prefix_freq  unique_origins_for_prefix  is_subprefix  unique_ases_in_path
0    192.168.1.0/24              3           45                 1                    0                3
1    10.0.0.0/8                  4           32                 1                    0                4
2    203.0.113.0/24              12          1                  3                    1                8     ← Suspicious
...
```

---

### 3. Rule-Based Detector (`src/detectors/rule_based.py`)

**Purpose**: Applies deterministic rules to detect known hijack patterns.

**Advantages**:
- ✅ Fast execution (O(n) complexity)
- ✅ Explainable decisions (can audit why flagged)
- ✅ High precision (few false positives)

**Three Detection Rules**:

**Rule 1: AS Path Length Check**
```
IF as_path_length > 7 THEN flag as anomaly
REASON: Legitimate routes rarely exceed 7 hops; longer paths suggest manipulation
```

**Rule 2: Origin AS Verification**
```
IF origin_as doesn't match known_prefix_origins THEN flag as anomaly
REASON: Known prefixes should always originate from specific ASes
Known Mappings:
  - 192.168.1.0/24 → should originate from AS105
  - 10.0.0.0/8 → should originate from AS110
  - etc.
```

**Rule 3: Subprefix Detection**
```
IF prefix_length > /24 (IPv4) THEN flag as anomaly
REASON: Overly specific prefixes suggest subprefix hijacking attempt
```

**Alert Score**: Combines all rules with OR logic
```
alert = (path_length > 7) OR (origin_mismatch) OR (is_subprefix)
```

---

### 4. Graph-Based Detector (`src/detectors/graph_based.py`)

**Purpose**: Detects anomalies by comparing observed paths against a baseline topology.

**How It Works**:

1. **Baseline Building** (Training Phase):
   - Receives 1000 "clean" BGP announcements
   - Extracts AS-to-AS connections from paths
   - Builds a NetworkX graph representing the known topology
   - Stores this as the baseline model

2. **Anomaly Detection** (Testing Phase):
   - For each incoming announcement, extract the AS path
   - Check each consecutive hop against the baseline graph:
     - Does the edge exist? → ✓ Normal
     - Missing edge but ASes are known → Calculate shortest path distance
     - If shortest path distance > 2, direct connection is suspicious
     - If either AS is unknown (new), flag as potential anomaly

**Example**:
```
Known Baseline Topology:
AS100 ← → AS110 ← → AS120 ← → AS130

Incoming Announcement Path: 100 → 105 → 130
Analysis:
  - Edge (100, 105): NOT in baseline → Check distance
  - Shortest path in graph: 100 → 110 → 120 → 130 (distance 3)
  - Direct connection (100, 105, 130) is suspiciously short!
  - ALERT: Anomalous path detected
```

**Advantages**:
- ✅ Detects novel attack patterns not seen before
- ✅ Identifies suspicious shortcuts in known networks
- ✅ Topology-aware (understands network structure)

---

### 5. ML-Based Detector (`src/detectors/ml_based.py`)

**Purpose**: Learns hijack patterns from training data using RandomForest.

**Algorithm**: RandomForest (100 trees, random_state=42)

**Training Process**:
```python
# Input: Feature matrix (500 samples) + labels (0/1)
features = [as_path_length, prefix_freq, unique_origins, is_subprefix, unique_ases_in_path]
labels = [0, 1, 0, 1, ...] # Ground truth hijack labels

clf = RandomForestClassifier(n_estimators=100, random_state=42)
clf.fit(features, labels)
```

**Testing/Inference**:
```python
# For new announcements
predictions = clf.predict(feature_matrix)  # Returns 0 or 1
probabilities = clf.predict_proba(feature_matrix)  # Returns [prob_normal, prob_hijack]
```

**What RandomForest Learns**:
- Combinations of features that indicate hijacks
- Feature importance weights
- Non-linear decision boundaries

**Advantages**:
- ✅ Handles complex, non-linear patterns
- ✅ Automatically learns feature interactions
- ✅ Robust to outliers

---

### 6. Hybrid Engine (`src/hybrid_engine.py`)

**Purpose**: Fuses decisions from all three detectors.

**Consensus Voting Logic**:

```
FOR each announcement:
    rule_alert = RuleBasedDetector.detect()        # 0 or 1
    graph_alert = GraphBasedDetector.detect()      # 0 or 1
    ml_alert = MLBasedDetector.detect()            # 0 or 1
    
    hybrid_score = rule_alert + graph_alert + ml_alert  # Sum 0-3
    
    IF rule_alert == 1:
        is_hijack_predicted = 1  # Rule has HIGH priority
    ELIF hybrid_score >= 2:
        is_hijack_predicted = 1  # Majority vote
    ELSE:
        is_hijack_predicted = 0  # Consensus: normal
```

**Decision Matrix**:
```
Rule  Graph  ML  →  Prediction
─────────────────────────────
 0     0     0  →  NORMAL (score=0)
 0     0     1  →  NORMAL (score=1, <2)
 0     1     1  →  HIJACK (score=2, ≥2)
 0     1     0  →  NORMAL (score=1, <2)
 1     0     0  →  HIJACK (rule=1, priority)
 1     1     0  →  HIJACK (rule=1, priority)
 1     1     1  →  HIJACK (rule=1, priority)
 ...
```

**Why This Approach?**:
- **Rule-Based Priority**: Rules catch known patterns with high confidence
- **Majority Voting**: Two detectors agreeing provides additional confidence
- **Balanced**: Reduces false positives without missing real hijacks

---

## Data Flow

### Complete Pipeline Execution

```
STEP 1: DATA GENERATION & PREPARATION
├─ Generate 1500 synthetic BGP announcements
├─ Split: 1000 baseline + 500 test stream
├─ Extract features for both datasets
└─ Log: "Generated 500 test records with 25 anomalies"

STEP 2: MODEL TRAINING
├─ Graph-Based:
│  └─ Build topology from 1000 baseline records
│     └─ Creates graph with ~150 nodes, ~200 edges
├─ ML-Based:
│  └─ Train RandomForest on baseline features + labels
│     └─ Learns decision boundaries
└─ Rule-Based:
   └─ No training needed (stateless rules)

STEP 3: DETECTION (Parallel Execution)
├─ For each of 500 test announcements:
│  ├─ Apply Rule-Based rules → 0 or 1
│  ├─ Apply Graph-Based topology check → 0 or 1
│  └─ Apply ML-Based classification → 0 or 1

STEP 4: FUSION & DECISION
├─ Combine 3 alerts using consensus voting
├─ Calculate hybrid_score (0-3)
├─ Determine final prediction (0 or 1)
└─ Add confidence metrics

STEP 5: EVALUATION
├─ Compare predictions vs ground truth
├─ Calculate metrics:
│  ├─ Accuracy: % correct predictions
│  ├─ Precision: % predicted hijacks that are real
│  └─ Recall: % real hijacks that were detected
└─ Print classification report

STEP 6: VISUALIZATION & OUTPUT
├─ Save results to CSV
│  └─ hybrid_detection_alerts.csv
├─ Generate interactive dashboard
│  └─ bgp_topology_dashboard.html
│     ├─ Blue nodes: normal ASes
│     ├─ Red nodes: ASes in suspicious paths
│     ├─ Gray edges: normal routes
│     └─ Red edges: anomalous routes
└─ Log: "Pipeline complete!"
```

---

## Detection Engines

### Engine Comparison Matrix

| Aspect | Rule-Based | Graph-Based | ML-Based |
|--------|-----------|-------------|----------|
| **Speed** | ⚡ Very Fast | ⚡⚡ Fast | ⚡⚡⚡ Medium |
| **Accuracy** | 65-75% | 70-80% | 75-85% |
| **Explainability** | 100% (clear rules) | 80% (topology-based) | 40% (black box) |
| **False Positives** | Very Low | Low | Medium |
| **False Negatives** | Medium | Low | Very Low |
| **Training Required** | No | Yes | Yes |
| **New Attack Detection** | No | Possible | Limited |
| **Known Attack Detection** | Yes | Moderate | Yes |

### When Each Engine is Most Useful

**Rule-Based is Best For**:
- Detecting known attack patterns
- High-precision filtering
- Performance-critical scenarios
- Regulatory compliance (explainability)

**Graph-Based is Best For**:
- Detecting BGP manipulation attempts
- Identifying topology anomalies
- New types of attacks
- Network structure analysis

**ML-Based is Best For**:
- Complex pattern recognition
- Reducing false negatives
- Adapting to evolving threats
- Statistical anomaly detection

---

## How It Works

### Execution Flow Diagram

The system follows this execution sequence:

```
START (main.py)
    ↓
┌─────────────────────────────────────────┐
│ 1. INITIALIZATION & DATA LOADING        │
│    - Create BGPDataLoader instance      │
│    - Generate 1500 synthetic records    │
│    - Split into baseline & test streams │
└─────────────────────────────────────────┘
    ↓
┌─────────────────────────────────────────┐
│ 2. FEATURE EXTRACTION                   │
│    - Extract features from baseline     │
│    - Extract features from test stream  │
└─────────────────────────────────────────┘
    ↓
┌─────────────────────────────────────────┐
│ 3. DETECTOR INITIALIZATION & TRAINING   │
│    - Initialize 3 detectors             │
│    - Build Graph topology from baseline │
│    - Train ML classifier on baseline    │
│    - Rule-Based detector ready (no      │
│      training needed)                   │
└─────────────────────────────────────────┘
    ↓
┌─────────────────────────────────────────┐
│ 4. HYBRID ENGINE DETECTION              │
│    For each test record:                │
│    - Apply Rule-Based detector          │
│    - Apply Graph-Based detector         │
│    - Apply ML-Based detector            │
│    - Run consensus voting               │
│    - Generate prediction & score        │
└─────────────────────────────────────────┘
    ↓
┌─────────────────────────────────────────┐
│ 5. EVALUATION METRICS                   │
│    - Compare predictions vs ground truth│
│    - Calculate accuracy, precision,     │
│      recall, F1-score                   │
│    - Print classification report        │
└─────────────────────────────────────────┘
    ↓
┌─────────────────────────────────────────┐
│ 6. RESULTS & VISUALIZATION              │
│    - Save alerts to CSV file            │
│    - Build final topology graph         │
│    - Generate Plotly dashboard          │
│    - Output HTML visualization          │
└─────────────────────────────────────────┘
    ↓
  END
```

### Per-Record Detection Workflow

For each BGP announcement:

```
INPUT: BGP Announcement
  timestamp: 1234567890
  prefix: "192.168.1.0/24"
  origin_as: 105
  as_path: "110 115 120 105"
  is_hijack: 0 (ground truth)

    ↓

FEATURE EXTRACTION
  as_path_length: 4
  prefix_freq: 45
  unique_origins_for_prefix: 1
  is_subprefix: 0
  unique_ases_in_path: 4

    ↓ (PARALLEL)

┌──────────────────────┬──────────────────────┬──────────────────────┐
│   RULE-BASED         │   GRAPH-BASED        │   ML-BASED           │
├──────────────────────┼──────────────────────┼──────────────────────┤
│ Rule 1: 4 ≤ 7? ✓    │ Check edges in known │ Predict using        │
│ Rule 2: Origin OK? ✓ │ topology:            │ RandomForest:        │
│ Rule 3: /24 OK? ✓    │ - (110,115)? ✓ Yes   │ Score: 0.15          │
│                      │ - (115,120)? ✓ Yes   │ Prediction: 0        │
│ RESULT: 0            │ - (120,105)? ✓ Yes   │ RESULT: 0            │
│ (Normal)             │ RESULT: 0            │ (Normal)             │
│                      │ (Normal)             │                      │
└──────────────────────┴──────────────────────┴──────────────────────┘

    ↓

CONSENSUS VOTING
  rule_alert:  0
  graph_alert: 0
  ml_alert:    0
  hybrid_score: 0

  Is rule_alert == 1? NO
  Is hybrid_score >= 2? NO
  
  FINAL DECISION: 0 (NORMAL)

    ↓

OUTPUT: Prediction = 0, Confidence_Score = 0
```

---

## Installation & Dependencies

Located in `requirements.txt`:

```
pandas==2.2.1          # Data manipulation & analysis
networkx==3.2.1        # Graph algorithms & network analysis
scikit-learn==1.4.1    # Machine learning (RandomForest, metrics)
plotly==5.20.0         # Interactive visualization
numpy==1.26.4          # Numerical computing
```

**Installation**:
```bash
pip install -r requirements.txt
```

---

## Running the System

### Step 1: Ensure Dependencies are Installed
```bash
pip install -r requirements.txt
```

### Step 2: Execute the Main Pipeline
```bash
python main.py
```

### Step 3: View Results

**Console Output**:
- Initialization messages
- Number of records generated
- Training completion logs
- Detection metrics (Accuracy, Precision, Recall)
- Classification report with true positives/negatives

**Generated Files**:

1. **hybrid_detection_alerts.csv**
   - Columns: timestamp, prefix, origin_as, as_path, is_hijack (ground truth), 
     rule_alert, graph_alert, ml_alert, hybrid_score, is_hijack_predicted
   - Used for further analysis and auditing

2. **bgp_topology_dashboard.html**
   - Open in any web browser
   - Interactive Plotly visualization showing:
     - Blue nodes: Normal autonomous systems
     - Red nodes: ASes involved in suspicious paths
     - Gray edges: Normal routes
     - Red edges: Anomalous routes
   - Hover over nodes/edges for details

### Step 4: Interpreting Results

**Accuracy**: Overall correctness (true positives + true negatives) / total
- 90%+ = Excellent detection performance
- 75-90% = Good, with some false positives/negatives
- <75% = Needs tuning

**Precision**: Of predicted hijacks, how many are actual hijacks
- High precision = Few false alarms (fewer innocent routes flagged)

**Recall**: Of actual hijacks, how many were detected
- High recall = Few missed hijacks (catches most real attacks)

---

## Architecture Diagrams

### System Components Interaction

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         BGP HIJACK DETECTION SYSTEM                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  INPUT PIPELINE                                                             │
│  ┌──────────────────────────────────────────────────────────────────┐      │
│  │  BGP Data Loader (data_loader.py)                                │      │
│  │  - Generates synthetic BGP announcements                         │      │
│  │  - Creates 3 types of hijack scenarios                           │      │
│  │  - Output: DataFrame(timestamp, prefix, origin_as, as_path)     │      │
│  └──────────────────────────────────────────────────────────────────┘      │
│                                    ↓                                        │
│  ┌──────────────────────────────────────────────────────────────────┐      │
│  │  Feature Extractor (features.py)                                 │      │
│  │  - Computes 5 features from BGP data                             │      │
│  │  - Output: Feature matrix (as_path_length, prefix_freq, etc.)   │      │
│  └──────────────────────────────────────────────────────────────────┘      │
│                          ↓                    ↓                            │
│              [Baseline Data]          [Test Stream Data]                   │
│                          ↓                    ↓                            │
│  TRAINING PIPELINE (Baseline)       │  DETECTION PIPELINE (Test)          │
│  ┌─────────────────────────┐        │  ┌──────────────────────────┐       │
│  │ Rule-Based Detector     │        │  │ Rule-Based Detector      │       │
│  │ (No training needed)    │        │  │ Apply 3 deterministic    │       │
│  │                         │        │  │ rules → Alert 0/1        │       │
│  └─────────────────────────┘        │  └──────────────────────────┘       │
│  ┌─────────────────────────┐        │  ┌──────────────────────────┐       │
│  │ Graph-Based Detector    │        │  │ Graph-Based Detector     │       │
│  │ build_topology(baseline)│        │  │ detect(test_stream)      │       │
│  │ → NetworkX graph        │        │  │ → Alert 0/1              │       │
│  └─────────────────────────┘        │  └──────────────────────────┘       │
│  ┌─────────────────────────┐        │  ┌──────────────────────────┐       │
│  │ ML-Based Detector       │        │  │ ML-Based Detector        │       │
│  │ train(features, labels) │        │  │ predict(test_features)   │       │
│  │ → RandomForest model    │        │  │ → Alert 0/1              │       │
│  └─────────────────────────┘        │  └──────────────────────────┘       │
│                                     │                                      │
│                                     │  FUSION LAYER                       │
│                                     │  ┌──────────────────────────┐       │
│                                     │  │ Hybrid Engine            │       │
│                                     │  │ Consensus Voting:        │       │
│                                     │  │ IF rule_alert OR         │       │
│                                     │  │    (score >= 2)          │       │
│                                     │  │ THEN predict = 1         │       │
│                                     │  └──────────────────────────┘       │
│                                     │           ↓                         │
│                                     │  OUTPUT: Predictions + Scores       │
│  ┌──────────────────────────────────────────────────────────────────┐    │
│  │ Evaluation Metrics (sklearn)                                     │    │
│  │ - accuracy_score(y_true, y_pred)                                │    │
│  │ - classification_report (precision, recall, F1)                 │    │
│  └──────────────────────────────────────────────────────────────────┘    │
│                                    ↓                                      │
│  ┌──────────────────────────────────────────────────────────────────┐    │
│  │ OUTPUT LAYER                                                     │    │
│  │ ├─ CSV Export: hybrid_detection_alerts.csv                      │    │
│  │ └─ Visualization: Graph + Plotly Dashboard                      │    │
│  │    └─ bgp_topology_dashboard.html                               │    │
│  └──────────────────────────────────────────────────────────────────┘    │
│                                                                            │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Flowcharts

### Main Execution Flowchart

```
flowchart TD
    A["START: main.py"] --> B["Initialize BGPDataLoader<br/>num_records=1500<br/>anomaly_rate=0.05"]
    
    B --> C["Generate Synthetic Data<br/>df_raw with 1500 announcements"]
    
    C --> D["Split Data"]
    D --> D1["df_baseline<br/>1000 clean records<br/>is_hijack=0"]
    D --> D2["df_stream<br/>500 test records<br/>~25 hijacks"]
    
    D1 --> E["Feature Extraction"]
    D2 --> F["Feature Extraction"]
    
    E --> E_feat["features_based<br/>from baseline"]
    F --> F_feat["features_stream<br/>from test data"]
    
    D1 --> G["Graph-Based Detector<br/>build_topology<br/>150 nodes, 200 edges"]
    
    E_feat --> H["ML Detector<br/>train RandomForest<br/>on baseline"]
    
    G --> I["Hybrid Engine<br/>.detect method"]
    H --> I
    
    F_feat --> I
    D2 --> I
    
    I --> J1["Rule-Based<br/>apply 3 rules"]
    I --> J2["Graph-Based<br/>check edges"]
    I --> J3["ML-Based<br/>predict"]
    
    J1 --> K["Consensus Voting"]
    J2 --> K
    J3 --> K
    
    K --> L["Generate Results<br/>rule_alert, graph_alert, ml_alert<br/>hybrid_score, is_hijack_predicted"]
    
    L --> M["Evaluation Metrics<br/>accuracy_score<br/>classification_report"]
    
    M --> N["Display Results<br/>Accuracy, Precision, Recall"]
    
    N --> O["Save CSV<br/>hybrid_detection_alerts.csv"]
    
    O --> P["Build Topology Graph<br/>for visualization"]
    
    P --> Q["Create GraphVisualizer<br/>Plotly dashboard"]
    
    Q --> R["Generate HTML<br/>bgp_topology_dashboard.html"]
    
    R --> S["END<br/>Pipeline Complete"]
    
    style A fill:#90EE90
    style C fill:#87CEEB
    style D1 fill:#FFB6C1
    style D2 fill:#FFB6C1
    style G fill:#DDA0DD
    style H fill:#DDA0DD
    style I fill:#F0E68C
    style K fill:#F0E68C
    style S fill:#90EE90
```

### Detection Decision Logic Flowchart

```
flowchart TD
    A["BGP Announcement<br/>prefix, origin_as, as_path"] --> B["Extract Features<br/>as_path_length, prefix_freq,<br/>unique_origins, is_subprefix"]
    
    B --> C["PARALLEL DETECTION"]
    
    C --> R["Rule-Based:<br/>Check 3 rules<br/>(path_length, origin, subprefix)"]
    C --> G["Graph-Based:<br/>Check if edges exist<br/>in known topology"]
    C --> M["ML-Based:<br/>RandomForest<br/>prediction"]
    
    R -->|0 or 1| R_out["rule_alert"]
    G -->|0 or 1| G_out["graph_alert"]
    M -->|0 or 1| M_out["ml_alert"]
    
    R_out --> H["Consensus Voting<br/>hybrid_score = rule +<br/>graph + ml"]
    G_out --> H
    M_out --> H
    
    H --> H_check{"Is<br/>rule_alert<br/>== 1?"}
    
    H_check -->|YES| F1["🚨 HIJACK<br/>PREDICTED = 1<br/>(High Priority)"]
    H_check -->|NO| H_check2{"Is<br/>hybrid_score<br/>>= 2?"}
    
    H_check2 -->|YES| F1
    H_check2 -->|NO| F2["✓ NORMAL<br/>PREDICTED = 0"]
    
    F1 --> OUT["Output:<br/>is_hijack_predicted = 1<br/>confidence = HIGH"]
    F2 --> OUT["Output:<br/>is_hijack_predicted = 0<br/>confidence varies"]
    
    style A fill:#87CEEB
    style R fill:#FFB6C1
    style G fill:#FFB6C1
    style M fill:#FFB6C1
    style F1 fill:#FF1744
    style F2 fill:#00E676
    style OUT fill:#90EE90
```

### Feature Importance Flowchart

```
flowchart LR
    subgraph Raw["Raw BGP Data"]
        A1["timestamp"]
        A2["prefix"]
        A3["origin_as"]
        A4["as_path"]
    end
    
    subgraph Process["Feature Extraction"]
        B1["as_path_length<br/>count hops"]
        B2["prefix_freq<br/>count occurrences"]
        B3["unique_origins_for_prefix<br/>count distinct origins"]
        B4["is_subprefix<br/>check prefix length"]
        B5["unique_ases_in_path<br/>count distinct ASes"]
    end
    
    subgraph DetectorUse["Detector Usage"]
        C1["Rule-Based<br/>uses B1, B3, B4"]
        C2["Graph-Based<br/>uses B1, B5"]
        C3["ML-Based<br/>uses ALL features"]
    end
    
    A1 --> B1
    A4 --> B1
    A2 --> B2
    A2 --> B3
    A3 --> B3
    A2 --> B4
    A4 --> B5
    
    B1 --> C1
    B3 --> C1
    B4 --> C1
    B1 --> C2
    B5 --> C2
    B1 --> C3
    B2 --> C3
    B3 --> C3
    B4 --> C3
    B5 --> C3
    
    style B1 fill:#FFE4B5
    style B2 fill:#FFE4B5
    style B3 fill:#FFE4B5
    style B4 fill:#FFE4B5
    style B5 fill:#FFE4B5
```

---

## Example Walkthrough

### Scenario: Detecting a Path Hijack Attack

**Incoming BGP Announcement**:
```
timestamp: 1609459200
prefix: "203.0.113.0/24"
origin_as: 199
as_path: "100 105 110 115 120 125 130 135 140 145 120"
is_hijack: 1 (actual ground truth)
```

**Step 1: Feature Extraction**
```
as_path_length = 11
prefix_freq = 2
unique_origins_for_prefix = 1
is_subprefix = 0 (/24 is not > /24)
unique_ases_in_path = 10
```

**Step 2: Rule-Based Detection**
```
Rule 1: as_path_length (11) > 7? YES → ALERT
Rule 2: origin_as (199) != known origin (120)? YES → ALERT
Rule 3: is_subprefix (0) == 1? NO

Result: rule_alert = 1 (anomaly detected)
```

**Step 3: Graph-Based Detection**
```
Checking path edges: 100→105→110→...→145→120
- Edge (100, 105): Exists in baseline? NO
  - Shortest path in graph: 3 hops
  - Direct connection suspicious? YES → ALERT
- Additional edges missing...

Result: graph_alert = 1 (anomaly detected)
```

**Step 4: ML-Based Detection**
```
RandomForest prediction on features:
[11, 2, 1, 0, 10]
Probability: {normal: 0.25, hijack: 0.75}
Prediction: 1 (hijack)

Result: ml_alert = 1 (anomaly detected)
```

**Step 5: Consensus Voting**
```
rule_alert: 1
graph_alert: 1
ml_alert: 1
hybrid_score: 3

Is rule_alert == 1? YES → HIJACK PREDICTED

Result: is_hijack_predicted = 1 ✅ CORRECT!
```

**Comparison with Ground Truth**:
- Predicted: 1 (hijack)
- Actual: 1 (hijack)
- ✅ TRUE POSITIVE

---

## Troubleshooting & Tips

### Common Issues & Solutions

**Issue**: "No edges in graph after build_topology()"
- **Cause**: Baseline data contains no connections
- **Solution**: Ensure baseline DataFrame has valid as_path values

**Issue**: "ML model predicts 0 for all records"
- **Cause**: Training data imbalanced or model not converged
- **Solution**: Check training features and labels, adjust parameters

**Issue**: "High false positive rate"
- **Cause**: Detection thresholds too aggressive
- **Solution**: Increase consensus voting threshold (require 3/3 instead of 2/3)

**Issue**: "Dashboard HTML is empty"
- **Cause**: Plotly not rendering properly
- **Solution**: Ensure latest plotly version, check browser compatibility

### Performance Optimization

- **For Large Datasets**: Use batching in feature extraction
- **For Real-Time**: Cache baseline topology after first build
- **For Accuracy**: Tune RandomForest hyperparameters (n_estimators, max_depth)

---

## Future Enhancements

🔄 Potential improvements:
- [ ] Real BGP data integration (live RIPE RIS, RouteViews)
- [ ] Time-series anomaly detection (LSTM/GRU)
- [ ] Explainable AI (SHAP values)
- [ ] Autoencoder for unsupervised anomaly detection
- [ ] Reinforcement learning for adaptive thresholds
- [ ] Multi-label classification (multiple attack types)
- [ ] Streaming data pipeline (Apache Kafka integration)
- [ ] Web API for real-time detection service

---

## Summary

This system provides a robust, multi-method approach to BGP hijack detection:

✅ **Three complementary engines** catch different attack patterns
✅ **Consensus voting** reduces false alarms
✅ **Interactive visualization** for network analysis
✅ **Extensible architecture** for real-world BGP data
✅ **Interpretable results** for security operations teams

The hybrid approach balances speed (rule-based), context-awareness (graph-based), and learning capacity (ML-based) to create a powerful hijack detection system.

---