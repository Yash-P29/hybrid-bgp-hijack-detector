import plotly.graph_objects as go
import networkx as nx
import pandas as pd

class GraphVisualizer:
    def __init__(self, G, alerts_df: pd.DataFrame):
        self.G = G
        self.alerts_df = alerts_df

    def plot_topology(self, output_file="bgp_topology_dashboard.html"):
        """
        Creates an interactive Plotly visualization of the AS network topology,
        highlighting nodes and edges involved in suspicious routing paths.
        """
        # Identify suspicious paths
        anomalies = self.alerts_df[self.alerts_df['is_hijack_predicted'] == 1]
        
        suspicious_edges = set()
        suspicious_nodes = set()
        
        for _, row in anomalies.iterrows():
            path_str = str(row['as_path'])
            path = [int(p) for p in path_str.split()]
            for x in path:
                suspicious_nodes.add(x)
            for i in range(len(path)-1):
                suspicious_edges.add((path[i], path[i+1]))
                suspicious_edges.add((path[i+1], path[i])) # undirected safety
                
        # To make it render faster and clearer, let's use a spring layout
        pos = nx.spring_layout(self.G, seed=42)
        
        edge_x = []
        edge_y = []
        suspicious_edge_x = []
        suspicious_edge_y = []
        
        for edge in self.G.edges():
            x0, y0 = pos[edge[0]]
            x1, y1 = pos[edge[1]]
            
            if edge in suspicious_edges or (edge[1], edge[0]) in suspicious_edges:
                suspicious_edge_x.extend([x0, x1, None])
                suspicious_edge_y.extend([y0, y1, None])
            else:
                edge_x.extend([x0, x1, None])
                edge_y.extend([y0, y1, None])
                
        # Normal Edges Trace
        normal_edges_trace = go.Scatter(
            x=edge_x, y=edge_y,
            line=dict(width=0.5, color='#888'),
            hoverinfo='none',
            mode='lines',
            name='Normal Routes'
        )
        
        # Suspicious Edges Trace
        suspicious_edges_trace = go.Scatter(
            x=suspicious_edge_x, y=suspicious_edge_y,
            line=dict(width=2, color='red'),
            hoverinfo='none',
            mode='lines',
            name='Suspicious Routes'
        )
        
        node_x = []
        node_y = []
        node_colors = []
        node_texts = []
        
        for node in self.G.nodes():
            x, y = pos[node]
            node_x.append(x)
            node_y.append(y)
            node_texts.append(f"AS{node}")
            
            if node in suspicious_nodes:
                node_colors.append('red')
            else:
                node_colors.append('blue')
                
        node_trace = go.Scatter(
            x=node_x, y=node_y,
            mode='markers+text',
            hoverinfo='text',
            text=node_texts,
            textposition="top center",
            marker=dict(
                size=10,
                color=node_colors,
                line=dict(width=2, color='rgba(0,0,0,0.5)')
            ),
            name='Autonomous Systems'
        )
        
        fig = go.Figure(data=[normal_edges_trace, suspicious_edges_trace, node_trace],
             layout=go.Layout(
                title='<br>Hybrid BGP Hijack Detection AS Topology',
                titlefont_size=16,
                showlegend=True,
                hovermode='closest',
                margin=dict(b=20,l=5,r=5,t=40),
                annotations=[dict(
                    text="Red nodes/edges indicate flagged BGP anomalies",
                    showarrow=False,
                    xref="paper", yref="paper",
                    x=0.005, y=-0.002
                )],
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False))
        )
        
        print(f"Saving interactive visualization to: {output_file}")
        fig.write_html(output_file)
        # fig.show() can be used in Jupyter notebooks
