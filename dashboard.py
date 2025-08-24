"""
Network Anomaly Detection Dashboard

A Dash-based web application for visualizing network session anomalies,
FSA state transitions, and detection metrics.
"""

import dash
from dash import dcc, html, Input, Output, State, callback_context
import dash_bootstrap_components as dbc
import plotly.graph_objs as go
import plotly.express as px
from plotly.subplots import make_subplots
import pandas as pd
import json
import time
from datetime import datetime, timedelta
import base64
import io

from fsa_engine import TCPFSA, HTTPFSA
from event_schema import EventParser, NetworkEvent
from anomaly_detector import AnomalyDetector, AnomalyAnalyzer
from event_generator import EventGenerator


class NetworkAnomalyDashboard:
    """Main dashboard application for network anomaly detection"""
    
    def __init__(self):
        """Initialize the dashboard"""
        self.app = dash.Dash(__name__, external_stylesheets=[dbc.themes.BOOTSTRAP])
        self.app.title = "Network Anomaly Detection Dashboard"
        
        # Initialize components
        self.detector = None
        self.current_events = []
        self.current_anomalies = []
        self.fsa_graph = None
        
        # Setup layout and callbacks
        self.setup_layout()
        self.setup_callbacks()
    
    def setup_layout(self):
        """Setup the dashboard layout"""
        self.app.layout = dbc.Container([
            # Header
            dbc.Row([
                dbc.Col([
                    html.H1("🔍 Network Anomaly Detection Dashboard", 
                           className="text-center mb-4"),
                    html.P("Finite State Automaton-based network session analysis", 
                           className="text-center text-muted")
                ])
            ]),
            
            # Controls Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Controls", className="card-title"),
                            dbc.Row([
                                dbc.Col([
                                    html.Label("Protocol:"),
                                    dcc.Dropdown(
                                        id="protocol-selector",
                                        options=[
                                            {"label": "TCP-like", "value": "tcp"},
                                            {"label": "HTTP-like", "value": "http"}
                                        ],
                                        value="tcp",
                                        clearable=False
                                    )
                                ], width=3),
                                dbc.Col([
                                    html.Label("Generate Dataset:"),
                                    dbc.Button("Low Anomaly", id="gen-low-btn", 
                                             color="success", className="me-2"),
                                    dbc.Button("High Anomaly", id="gen-high-btn", 
                                             color="warning", className="me-2"),
                                    dbc.Button("Mixed", id="gen-mixed-btn", 
                                             color="info")
                                ], width=6),
                                dbc.Col([
                                    html.Label("Upload CSV:"),
                                    dcc.Upload(
                                        id="upload-data",
                                        children=html.Div([
                                            "Drag and Drop or ",
                                            html.A("Select Files")
                                        ]),
                                        style={
                                            "width": "100%",
                                            "height": "60px",
                                            "lineHeight": "60px",
                                            "borderWidth": "1px",
                                            "borderStyle": "dashed",
                                            "borderRadius": "5px",
                                            "textAlign": "center",
                                            "margin": "10px"
                                        },
                                        multiple=False
                                    )
                                ], width=3)
                            ])
                        ])
                    ])
                ])
            ], className="mb-4"),
            
            # KPI Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4(id="total-events", children="0"),
                            html.P("Total Events", className="card-text text-muted")
                        ])
                    ], color="primary", outline=True)
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4(id="total-sessions", children="0"),
                            html.P("Total Sessions", className="card-text text-muted")
                        ])
                    ], color="success", outline=True)
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4(id="anomaly-count", children="0"),
                            html.P("Anomalies Detected", className="card-text text-muted")
                        ])
                    ], color="danger", outline=True)
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4(id="anomaly-rate", children="0%"),
                            html.P("Anomaly Rate", className="card-text text-muted")
                        ])
                    ], color="warning", outline=True)
                ], width=3)
            ], className="mb-4"),
            
            # Main Content Row
            dbc.Row([
                # Left Column - Charts
                dbc.Col([
                    # Anomalies Timeline
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Anomalies Timeline", className="card-title"),
                            dcc.Graph(id="anomalies-timeline")
                        ])
                    ], className="mb-4"),
                    
                    # FSA State Distribution
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Session State Distribution", className="card-title"),
                            dcc.Graph(id="state-distribution")
                        ])
                    ])
                ], width=8),
                
                # Right Column - FSA Graph
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("FSA Transition Graph", className="card-title"),
                            dcc.Graph(id="fsa-graph")
                        ])
                    ])
                ], width=4)
            ], className="mb-4"),
            
            # Anomalies Table Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Detected Anomalies", className="card-title"),
                            html.Div(id="anomalies-table")
                        ])
                    ])
                ])
            ], className="mb-4"),
            
            # Session Inspector Row
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Session Inspector", className="card-title"),
                            html.Div(id="session-inspector")
                        ])
                    ])
                ])
            ])
            
        ], fluid=True)
    
    def setup_callbacks(self):
        """Setup dashboard callbacks"""
        
        @self.app.callback(
            [Output("total-events", "children"),
             Output("total-sessions", "children"),
             Output("anomaly-count", "children"),
             Output("anomaly-rate", "children")],
            [Input("gen-low-btn", "n_clicks"),
             Input("gen-high-btn", "n_clicks"),
             Input("gen-mixed-btn", "n_clicks"),
             Input("upload-data", "contents"),
             Input("protocol-selector", "value")]
        )
        def update_kpis(low_clicks, high_clicks, mixed_clicks, upload_contents, protocol):
            """Update KPI metrics"""
            ctx = callback_context
            if not ctx.triggered:
                return "0", "0", "0", "0%"
            
            trigger_id = ctx.triggered[0]["prop_id"].split(".")[0]
            
            # Initialize detector if protocol changed
            if trigger_id == "protocol-selector" or self.detector is None:
                self.detector = AnomalyDetector(protocol=protocol)
                self.fsa_graph = self.detector.get_fsa_graph()
            
            # Generate or load events
            if trigger_id == "gen-low-btn":
                generator = EventGenerator()
                self.current_events = generator.generate_low_anomaly_dataset()
            elif trigger_id == "gen-high-btn":
                generator = EventGenerator()
                self.current_events = generator.generate_high_anomaly_dataset()
            elif trigger_id == "gen-mixed-btn":
                generator = EventGenerator()
                self.current_events = generator.generate_mixed_dataset()
            elif trigger_id == "upload-data" and upload_contents:
                self.current_events = self.parse_uploaded_file(upload_contents)
            
            # Process events if we have any
            if self.current_events:
                self.detector.reset()
                self.current_anomalies = self.detector.process_events(self.current_events)
                
                # Get statistics
                stats = self.detector.get_statistics()
                
                return (str(stats['total_events']),
                       str(stats['total_sessions']),
                       str(stats['anomaly_count']),
                       f"{stats['anomaly_rate']:.1%}")
            
            return "0", "0", "0", "0%"
        
        @self.app.callback(
            Output("anomalies-timeline", "figure"),
            [Input("gen-low-btn", "n_clicks"),
             Input("gen-high-btn", "n_clicks"),
             Input("gen-mixed-btn", "n_clicks"),
             Input("upload-data", "contents")]
        )
        def update_anomalies_timeline(low_clicks, high_clicks, mixed_clicks, upload_contents):
            """Update anomalies timeline chart"""
            if not self.current_anomalies:
                return go.Figure().add_annotation(
                    text="No anomalies detected",
                    xref="paper", yref="paper",
                    x=0.5, y=0.5, showarrow=False
                )
            
            # Create timeline data
            df = pd.DataFrame([
                {
                    'timestamp': datetime.fromtimestamp(a.timestamp),
                    'session_id': a.session_id,
                    'event': a.event,
                    'severity': a.severity,
                    'reason': a.reason[:50] + "..." if len(a.reason) > 50 else a.reason
                }
                for a in self.current_anomalies
            ])
            
            # Group by time buckets
            df['time_bucket'] = df['timestamp'].dt.floor('1min')
            timeline_data = df.groupby('time_bucket').size().reset_index(name='count')
            
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=timeline_data['time_bucket'],
                y=timeline_data['count'],
                mode='lines+markers',
                name='Anomalies',
                line=dict(color='red', width=2),
                marker=dict(size=8)
            ))
            
            fig.update_layout(
                title="Anomalies Over Time",
                xaxis_title="Time",
                yaxis_title="Number of Anomalies",
                hovermode='x unified',
                showlegend=False
            )
            
            return fig
        
        @self.app.callback(
            Output("state-distribution", "figure"),
            [Input("gen-low-btn", "n_clicks"),
             Input("gen-high-btn", "n_clicks"),
             Input("gen-mixed-btn", "n_clicks"),
             Input("upload-data", "contents")]
        )
        def update_state_distribution(low_clicks, high_clicks, mixed_clicks, upload_contents):
            """Update session state distribution chart"""
            if not self.detector or not self.detector.sessionizer.sessions:
                return go.Figure().add_annotation(
                    text="No sessions processed",
                    xref="paper", yref="paper",
                    x=0.5, y=0.5, showarrow=False
                )
            
            # Get session states
            states = [s.current_state for s in self.detector.sessionizer.sessions.values()]
            state_counts = pd.Series(states).value_counts()
            
            fig = go.Figure(data=[go.Pie(
                labels=state_counts.index,
                values=state_counts.values,
                hole=0.3
            )])
            
            fig.update_layout(
                title="Session State Distribution",
                showlegend=True
            )
            
            return fig
        
        @self.app.callback(
            Output("fsa-graph", "figure"),
            [Input("protocol-selector", "value")]
        )
        def update_fsa_graph(protocol):
            """Update FSA transition graph"""
            if not self.detector:
                self.detector = AnomalyDetector(protocol=protocol)
            
            graph_data = self.detector.get_fsa_graph()
            
            # Create network graph
            edge_trace = go.Scatter(
                x=[], y=[],
                line=dict(width=0.5, color='#888'),
                hoverinfo='none',
                mode='lines')
            
            node_trace = go.Scatter(
                x=[], y=[],
                mode='markers+text',
                hoverinfo='text',
                text=[],
                textposition="middle center",
                marker=dict(
                    showscale=True,
                    colorscale='YlGnBu',
                    size=20,
                    colorbar=dict(
                        thickness=15,
                        title='Node Connections',
                        xanchor='left',
                        titleside='right'
                    )
                ))
            
            # Position nodes in a circle
            import math
            num_nodes = len(graph_data['nodes'])
            for i, node in enumerate(graph_data['nodes']):
                angle = 2 * math.pi * i / num_nodes
                x = math.cos(angle)
                y = math.sin(angle)
                node_trace['x'] += tuple([x])
                node_trace['y'] += tuple([y])
                node_trace['text'] += tuple([node['label']])
            
            # Add edges
            for edge in graph_data['edges']:
                from_idx = next(i for i, n in enumerate(graph_data['nodes']) if n['id'] == edge['from'])
                to_idx = next(i for i, n in enumerate(graph_data['nodes']) if n['id'] == edge['to'])
                
                x0, y0 = node_trace['x'][from_idx], node_trace['y'][from_idx]
                x1, y1 = node_trace['x'][to_idx], node_trace['y'][to_idx]
                
                edge_trace['x'] += tuple([x0, x1, None])
                edge_trace['y'] += tuple([y0, y1, None])
            
            fig = go.Figure(data=[edge_trace, node_trace],
                          layout=go.Layout(
                              title=f'{protocol.upper()} FSA Transition Graph',
                              showlegend=False,
                              hovermode='closest',
                              margin=dict(b=20,l=5,r=5,t=40),
                              xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                              yaxis=dict(showgrid=False, zeroline=False, showticklabels=False))
                          )
            
            return fig
        
        @self.app.callback(
            Output("anomalies-table", "children"),
            [Input("gen-low-btn", "n_clicks"),
             Input("gen-high-btn", "n_clicks"),
             Input("gen-mixed-btn", "n_clicks"),
             Input("upload-data", "contents")]
        )
        def update_anomalies_table(low_clicks, high_clicks, mixed_clicks, upload_contents):
            """Update anomalies table"""
            if not self.current_anomalies:
                return html.P("No anomalies detected")
            
            # Create table rows
            table_rows = []
            for anomaly in self.current_anomalies[:20]:  # Show first 20
                row = dbc.Row([
                    dbc.Col(datetime.fromtimestamp(anomaly.timestamp).strftime("%H:%M:%S"), width=2),
                    dbc.Col(anomaly.session_id, width=2),
                    dbc.Col(f"{anomaly.src} -> {anomaly.dst}", width=3),
                    dbc.Col(anomaly.event, width=1),
                    dbc.Col(anomaly.current_state, width=2),
                    dbc.Col(anomaly.reason[:50] + "..." if len(anomaly.reason) > 50 else anomaly.reason, width=2)
                ], className="mb-2")
                table_rows.append(row)
            
            return html.Div([
                html.H6(f"Showing {min(len(self.current_anomalies), 20)} of {len(self.current_anomalies)} anomalies"),
                html.Div(table_rows)
            ])
        
        @self.app.callback(
            Output("session-inspector", "children"),
            [Input("gen-low-btn", "n_clicks"),
             Input("gen-high-btn", "n_clicks"),
             Input("gen-mixed-btn", "n_clicks"),
             Input("upload-data", "contents")]
        )
        def update_session_inspector(low_clicks, high_clicks, mixed_clicks, upload_contents):
            """Update session inspector"""
            if not self.detector or not self.detector.sessionizer.sessions:
                return html.P("No sessions to inspect")
            
            # Show session summary
            sessions = list(self.detector.sessionizer.sessions.values())
            sessions.sort(key=lambda x: x.start_time)
            
            session_cards = []
            for session in sessions[:5]:  # Show first 5 sessions
                card = dbc.Card([
                    dbc.CardBody([
                        html.H6(f"Session: {session.session_id}"),
                        html.P(f"State: {session.current_state} | Events: {len(session.events)} | Anomalies: {len(session.anomalies)}"),
                        html.Small(f"Duration: {session.get_duration():.2f}s | Started: {datetime.fromtimestamp(session.start_time).strftime('%H:%M:%S')}")
                    ])
                ], className="mb-2")
                session_cards.append(card)
            
            return html.Div([
                html.H6(f"Session Overview (showing {min(len(sessions), 5)} of {len(sessions)})"),
                html.Div(session_cards)
            ])
    
    def parse_uploaded_file(self, contents):
        """Parse uploaded CSV file"""
        content_type, content_string = contents.split(',')
        decoded = base64.b64decode(content_string)
        
        try:
            if 'csv' in content_type:
                # Assume that the user uploaded a CSV file
                df = pd.read_csv(io.StringIO(decoded.decode('utf-8')))
                
                events = []
                for _, row in df.iterrows():
                    try:
                        event = NetworkEvent(
                            timestamp=float(row['timestamp']),
                            session_id=str(row['session_id']),
                            src=str(row['src']),
                            dst=str(row['dst']),
                            event=str(row['event']),
                            meta=json.loads(row['meta']) if 'meta' in row and pd.notna(row['meta']) else None
                        )
                        events.append(event)
                    except Exception as e:
                        print(f"Error parsing row {row}: {e}")
                        continue
                
                return events
            else:
                return []
        except Exception as e:
            print(f"Error parsing file: {e}")
            return []
    
    def run(self, debug=True, port=8050):
        """Run the dashboard"""
        print(f"Starting dashboard on http://localhost:{port}")
        self.app.run(debug=debug, port=port)


if __name__ == "__main__":
    # Create and run dashboard
    dashboard = NetworkAnomalyDashboard()
    dashboard.run()
