import networkx as nx
import pandas as pd

class GraphBasedDetector:
    def __init__(self):
        self.G = nx.Graph()
        self.is_trained = False

    def build_topology(self, df_normal: pd.DataFrame):
        """
        Builds a baseline AS topology from known normal BGP data.
        """
        for _, row in df_normal.iterrows():
            path = str(row['as_path']).split()
            path = [int(x) for x in path]
            
            # Add nodes and edges to graph
            if len(path) == 1:
                self.G.add_node(path[0])
            for i in range(len(path) - 1):
                self.G.add_edge(path[i], path[i+1])
                
        self.is_trained = True
        print(f"Graph topology built with {self.G.number_of_nodes()} nodes and {self.G.number_of_edges()} edges.")

    def detect(self, df: pd.DataFrame) -> pd.Series:
        """
        Detects anomalies by checking if paths contain unseen edges or skipped degrees.
        Returns a Series of 1 (anomaly) or 0 (normal).
        """
        if not self.is_trained:
            raise ValueError("Graph topology is not built yet. Call build_topology() first.")
            
        alerts = []
        
        for _, row in df.iterrows():
            path = str(row['as_path']).split()
            path = [int(x) for x in path]
            
            is_anomaly = 0
            for i in range(len(path) - 1):
                # If an edge between two ASes does not exist in our baseline topology
                if not self.G.has_edge(path[i], path[i+1]):
                    # Alternatively, check shortest path length in known graph.
                    # If they are very far apart in known graph but suddenly peer directly, it's suspicious.
                    if self.G.has_node(path[i]) and self.G.has_node(path[i+1]):
                        try:
                            # If shortest path in normal topology is > 2, a sudden direct link is highly suspicious
                            sp_length = nx.shortest_path_length(self.G, path[i], path[i+1])
                            if sp_length > 2:
                                is_anomaly = 1
                                break
                        except nx.NetworkXNoPath:
                            # No path exists at all in known topology
                            is_anomaly = 1
                            break
                    else:
                        # Completely new nodes might just be new ASes, but in our tight dataset we treat as suspicious
                        # We'll be lenient to new nodes to avoid false positives, but flag missing known edges
                        is_anomaly = 1 
                        break
            
            alerts.append(is_anomaly)
            
        return pd.Series(alerts, index=df.index)
        
    def get_graph(self):
        return self.G