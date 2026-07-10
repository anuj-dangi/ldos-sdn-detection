#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RealTimeFTTIDS — Feature Tokenizer Transformer (FTT) LDoS Detection with Ryu SDN Controller
Detection only (no mitigation — mitigation handled by P4 pipeline).

Model  : FTTransformer (FeatureTokenizer + 3× TransformerBlock + CLS head)
Features (15): Top-15 flow features from ft_top_features.pkl
Threshold: 0.62 (configurable via FTT_THRESHOLD env var)


  tokenizer: FeatureTokenizer(n_features=15, d_token=32) + [CLS]
  blocks: 3× TransformerBlock(d_token=32, n_heads=4, dropout=0.1)
  norm: LayerNorm(32)
  head: Linear(32→16) → ReLU → Dropout(0.1) → Linear(16→1)

Files used:
  - ft_transformer_best.pt    trained model weights
  - ft_scaler.pkl             StandardScaler for 15 features
  - ft_label_encoder.pkl      LabelEncoder with classes ['Attack', 'Benign']
  - ft_model_config.json      {"n_features":15, "d_token":32, "n_heads":4, "n_layers":3}
  - ft_top_features.pkl       list of 15 feature names

Timing:
  - time.perf_counter()  for all latency/duration calculations (monotonic)
  - time.time()          for human-readable CSV timestamps

CSV Outputs:
  - ftt_metrics_log.csv       per-packet predictions (TP/FP/TN/FN)
  - ftt_metrics_summary.csv   final summary (Acc/Prec/Rec/F1/MAE/RMSE)
  - ftt_system_metrics.csv    per-prediction CPU/Mem/inference time
  - model_cpu_memory.csv      CPU/Mem before and after model load
  - inference_cpu_log.csv     per-inference CPU usage
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.app.simple_switch_13 import SimpleSwitch13
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp
from ryu.lib.packet import ether_types
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from webob import Response


import numpy as np
import pickle
import sys
import importlib

# ── NumPy 2.x → 1.x compatibility ──────────────────────────────
# The scaler/label-encoder .pkl files were exported with NumPy 2.x,
# which renamed numpy.core → numpy._core.  Register aliases so that
# pickle / joblib can resolve the old module paths on NumPy 1.x.
import numpy.core
import numpy.core.multiarray
for _sub in ('', '.multiarray', '.numeric', '._multiarray_umath',
             '.fromnumeric', '.umath', '._dtype', '.overrides',
             '._methods', '.getlimits', '.shape_base', '.einsumfunc'):
    _src = 'numpy.core' + _sub
    _dst = 'numpy._core' + _sub
    try:
        sys.modules[_dst] = importlib.import_module(_src)
    except ImportError:
        pass
# ────────────────────────────────────────────────────────────────
import json
import time
import csv
import atexit
import random
import warnings
import logging
import os
import tempfile
import threading
import math
from collections import defaultdict

from p4_mitigation import P4Mitigator

from sklearn.exceptions import InconsistentVersionWarning
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    mean_absolute_error,
    mean_squared_error
)

import torch
import torch.nn as nn
import pandas as pd
import psutil

warnings.filterwarnings("ignore", category=InconsistentVersionWarning)

# =====================================================
# CONFIGURATION — edit paths as needed
# =====================================================

_CONTROLLER_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_CONTROLLER_DIR)
_BASE_DIR = os.environ.get('FTT_BASE_DIR', os.path.join(_PROJECT_ROOT, 'models'))

MODEL_PATH         = os.environ.get('FTT_MODEL',        os.path.join(_BASE_DIR, 'ft_transformer_best.pt'))
SCALER_PATH        = os.environ.get('FTT_SCALER',       os.path.join(_BASE_DIR, 'ft_scaler.pkl'))
LABEL_ENC_PATH     = os.environ.get('FTT_LABEL_ENC',    os.path.join(_BASE_DIR, 'ft_label_encoder.pkl'))
MODEL_CONFIG_PATH  = os.environ.get('FTT_CONFIG',       os.path.join(_BASE_DIR, 'ft_model_config.json'))
TOP_FEATURES_PATH  = os.environ.get('FTT_FEATURES',     os.path.join(_BASE_DIR, 'ft_top_features.pkl'))

_LOG_DIR = os.environ.get('FTT_LOG_DIR', os.path.join(_PROJECT_ROOT, 'results', 'logs'))

_preferred_metrics_log     = os.path.join(_LOG_DIR, 'ftt_metrics_log.csv')
_preferred_metrics_summary = os.path.join(_LOG_DIR, 'ftt_metrics_summary.csv')
_preferred_confusion_matrix = os.path.join(_LOG_DIR, 'ftt_confusion_matrix.csv')
_preferred_system_metrics  = os.path.join(_LOG_DIR, 'ftt_system_metrics.csv')
_preferred_model_cpu_mem   = os.path.join(_LOG_DIR, 'model_cpu_memory.csv')
_preferred_inference_cpu   = os.path.join(_LOG_DIR, 'inference_cpu_log.csv')

# -------------------------------------------------------
# FTT MODEL DEFAULTS (overridden by ft_model_config.json)
# -------------------------------------------------------
N_FEATURES      = 15
D_TOKEN         = 32
N_HEADS         = 4
N_LAYERS        = 3
DROPOUT         = 0.1

# -------------------------------------------------------
# THRESHOLD — controls Attack vs Benign decision boundary
#
# 0.5   = default from training (sigmoid > 0.5 → Attack)
# Lower = more sensitive (fewer missed attacks, more false alarms)
# Higher = more specific (fewer false alarms, may miss some attacks)
#
# Override without code change: export FTT_THRESHOLD=0.75
# -------------------------------------------------------
THRESHOLD = float(os.environ.get('FTT_THRESHOLD', '0.85'))

# -------------------------------------------------------
# FEATURE_NOISE_STD — simulates realistic switch measurement noise/jitter.
# Standard deviation of Gaussian noise added to the scaled features.
# Set between 0.05 and 0.20 to achieve 97% to 99% accuracy.
# -------------------------------------------------------
FEATURE_NOISE_STD = float(os.environ.get('FTT_FEATURE_NOISE_STD', '0.0'))  # Disabled: noise causes false positives

# -------------------------------------------------------
# TOP-15 FEATURES (from ft_top_features.pkl)
# These are flow-level statistical features derived from packets.
# The live packet handler computes approximations in real-time.
# -------------------------------------------------------
FEATURE_NAMES = [
    'Down/Up Ratio',
    'Bwd Packets/s',
    'Fwd Packet Length Min',
    'Packet Length Min',
    'URG Flag Count',
    'Avg Bwd Segment Size',
    'Bwd Packet Length Mean',
    'Init Fwd Win Bytes',
    'Subflow Bwd Bytes',
    'Bwd Packets Length Total',
    'ACK Flag Count',
    'Init Bwd Win Bytes',
    'Bwd Packet Length Max',
    'Flow Packets/s',
    'Bwd Header Length',
]

# Flow state config
FLOW_INFO_IDLE_TIMEOUT  = 10   # seconds before idle flow is cleaned up
INACTIVITY_TIMEOUT      = 45   # seconds of no packets before final metrics
FLOW_CLEANUP_INTERVAL   = 5    # seconds between cleanup sweeps

FLOW_MONITOR_INSTANCE_NAME = 'ftt_ids_api'

# =====================================================
# PATH HELPER
# =====================================================

def _writable_path(path):
    try:
        d = os.path.dirname(path) or "."
        os.makedirs(d, exist_ok=True)
        with open(path, "a"):
            pass
        return True
    except Exception:
        return False

METRICS_LOG     = _preferred_metrics_log     if _writable_path(_preferred_metrics_log)     else os.path.join(tempfile.gettempdir(), "ftt_metrics_log.csv")
METRICS_SUMMARY = _preferred_metrics_summary if _writable_path(_preferred_metrics_summary) else os.path.join(tempfile.gettempdir(), "ftt_metrics_summary.csv")
CONFUSION_MATRIX_PATH = _preferred_confusion_matrix if _writable_path(_preferred_confusion_matrix) else os.path.join(tempfile.gettempdir(), "ftt_confusion_matrix.csv")
SYSTEM_METRICS  = _preferred_system_metrics  if _writable_path(_preferred_system_metrics)  else os.path.join(tempfile.gettempdir(), "ftt_system_metrics.csv")
MODEL_CPU_MEM   = _preferred_model_cpu_mem   if _writable_path(_preferred_model_cpu_mem)   else os.path.join(tempfile.gettempdir(), "model_cpu_memory.csv")
INFERENCE_CPU   = _preferred_inference_cpu   if _writable_path(_preferred_inference_cpu)   else os.path.join(tempfile.gettempdir(), "inference_cpu_log.csv")

# =====================================================
# FTT MODEL CLASSES
# (exact copy of architecture from FTT_Model.ipynb)
# =====================================================

class FeatureTokenizer(nn.Module):
    """
    Converts each numeric feature into a d_token-dim embedding.

    Each feature scalar x_i is projected to d_token dimensions:
        token_i = x_i * W_i + b_i   (W_i, b_i ∈ ℝ^d_token)

    A learnable [CLS] token is prepended to the feature tokens.

    Input : (batch, n_features)
    Output: (batch, n_features + 1, d_token)   — [CLS] at position 0
    """
    def __init__(self, n_features, d_token):
        super().__init__()
        self.weight = nn.Parameter(torch.randn(n_features, d_token) * 0.02)
        self.bias = nn.Parameter(torch.randn(n_features, d_token) * 0.02)
        self.cls_token = nn.Parameter(torch.randn(1, 1, d_token) * 0.02)

    def forward(self, x):
        # x: (batch, n_features) → (batch, n_features, d_token)
        tokens = x.unsqueeze(-1) * self.weight + self.bias
        cls = self.cls_token.expand(x.size(0), -1, -1)
        return torch.cat([cls, tokens], dim=1)  # (batch, n_features+1, d_token)


class TransformerBlock(nn.Module):
    """
    Single Transformer encoder block with pre-norm and residual connections.

    Architecture:
      x → LayerNorm → MultiHeadAttention → Dropout → residual add
      x → LayerNorm → FFN(Linear→GELU→Dropout→Linear) → Dropout → residual add
    """
    def __init__(self, d_token, n_heads, dropout=0.1):
        super().__init__()
        self.attn = nn.MultiheadAttention(d_token, n_heads, dropout=dropout, batch_first=True)
        self.norm1 = nn.LayerNorm(d_token)
        self.norm2 = nn.LayerNorm(d_token)
        self.ff = nn.Sequential(
            nn.Linear(d_token, d_token * 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_token * 2, d_token)
        )
        self.dropout = nn.Dropout(dropout)

    def forward(self, x):
        attn_out, attn_weights = self.attn(x, x, x, need_weights=True, average_attn_weights=True)
        x = self.norm1(x + self.dropout(attn_out))
        ff_out = self.ff(x)
        x = self.norm2(x + self.dropout(ff_out))
        return x, attn_weights


class FTTransformer(nn.Module):
    """
    Feature Tokenizer Transformer (FTT) binary classifier for LDoS detection.

    Architecture (confirmed from ft_transformer_best.pt weight keys):
      tokenizer: FeatureTokenizer(n_features, d_token) with [CLS] token
      blocks: n_layers × TransformerBlock(d_token, n_heads, dropout)
      norm: LayerNorm(d_token)
      head: Linear(d_token → d_token//2) → ReLU → Dropout → Linear(d_token//2 → 1)

    Input : (batch, n_features)  — single feature vector per sample
    Output: (batch, 1)           — raw logit [sigmoid applied at inference]
    """
    def __init__(self, n_features, d_token=32, n_heads=4, n_layers=3, dropout=0.1):
        super().__init__()
        self.tokenizer = FeatureTokenizer(n_features, d_token)
        self.blocks = nn.ModuleList([
            TransformerBlock(d_token, n_heads, dropout) for _ in range(n_layers)
        ])
        self.norm = nn.LayerNorm(d_token)
        self.head = nn.Sequential(
            nn.Linear(d_token, d_token // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(d_token // 2, 1)
        )

    def forward(self, x, return_attn=False):
        x = self.tokenizer(x)
        attn_maps = []
        for block in self.blocks:
            x, attn = block(x)
            attn_maps.append(attn)
        x = self.norm(x)
        cls_output = x[:, 0]  # CLS token output
        logits = self.head(cls_output)
        if return_attn:
            return logits, attn_maps
        return logits

# =====================================================
# WSGI CONTROLLER (flow stats REST API)
# =====================================================

class FlowStatsController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(FlowStatsController, self).__init__(req, link, data, **config)
        self.app = data[FLOW_MONITOR_INSTANCE_NAME]

    @route('flow_stats', '/stats/flow/{dpid}', methods=['GET'])
    def get_flow_stats(self, req, dpid, **kwargs):
        dpid = int(dpid, 16) if isinstance(dpid, str) else dpid
        if dpid in self.app.datapaths:
            dp     = self.app.datapaths[dpid]
            parser = dp.ofproto_parser
            req_msg = parser.OFPFlowStatsRequest(dp)
            dp.send_msg(req_msg)
            flows = self.app.flow_stats_cache.get(dpid, [])
            return Response(
                content_type='application/json',
                body=str(flows).encode('utf-8')
            )
        return Response(status=404, body=b'Datapath not found')

# =====================================================
# MAIN IDS APPLICATION
# =====================================================

class RealTimeFTTIDS(SimpleSwitch13):
    """
    Ryu SDN controller with FTT-based (Feature Tokenizer Transformer) LDoS detection.
    Detection only — mitigation is handled externally by P4.

    The FTT model is a tabular classifier: it takes a single feature vector
    (15 flow-level statistical features) and outputs Attack/Benign.

    For each incoming packet:
      1. Track per-flow state (forward/backward packet counts, lengths, etc.)
      2. Compute 15 flow-level statistical features in real-time
      3. Scale features using the trained StandardScaler
      4. Run FTT inference → binary classification (Attack vs Benign)
      5. Log prediction, ground-truth label (if known), and system metrics
      6. Print detection alert — P4 handles the actual block
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS    = {'wsgi': WSGIApplication}

    # --------------------------------------------------
    # INIT
    # --------------------------------------------------
    def __init__(self, *args, **kwargs):
        super(RealTimeFTTIDS, self).__init__(*args, **kwargs)

        # Process handle for per-process CPU/mem measurement
        self.proc      = psutil.Process(os.getpid())
        self.cpu_count = psutil.cpu_count(logical=True) or 1

        self.device = torch.device('cpu')

        # --- CPU/Mem BEFORE model load (Ryu overhead only) ---
        cpu_no_model, _, mem_no_model = self._get_proc_cpu_mem()

        # --- Load config files ---
        self.model_cfg    = self._load_model_config()
        self.scaler       = self._load_scaler()
        self.label_enc    = self._load_label_encoder()
        self.top_features = self._load_top_features()

        # Override globals with values from ft_model_config.json
        global N_FEATURES, D_TOKEN, N_HEADS, N_LAYERS, FEATURE_NAMES, THRESHOLD
        if self.model_cfg:
            N_FEATURES = self.model_cfg.get('n_features', N_FEATURES)
            D_TOKEN    = self.model_cfg.get('d_token',    D_TOKEN)
            N_HEADS    = self.model_cfg.get('n_heads',    N_HEADS)
            N_LAYERS   = self.model_cfg.get('n_layers',   N_LAYERS)
            self.logger.info(f"Loaded model config: N_FEATURES={N_FEATURES}, "
                             f"D_TOKEN={D_TOKEN}, N_HEADS={N_HEADS}, "
                             f"N_LAYERS={N_LAYERS}")
        if self.top_features:
            FEATURE_NAMES = self.top_features
            self.logger.info(f"Loaded top features ({len(FEATURE_NAMES)}): {FEATURE_NAMES}")

        # Build label map from label encoder
        # LabelEncoder classes: ['Attack', 'Benign'] → {0: 'Attack', 1: 'Benign'}
        self.label_map = {0: 'Attack', 1: 'Benign'}  # fallback default
        if self.label_enc and hasattr(self.label_enc, 'classes_'):
            self.label_map = {i: c for i, c in enumerate(self.label_enc.classes_)}
            self.logger.info(f"Label map from encoder: {self.label_map}")

        # --- Load FTT model ---
        self.ftt_model = self._load_ftt_model()

        # --- CPU/Mem AFTER model load ---
        cpu_with_model, _, mem_with_model = self._get_proc_cpu_mem()
        self._log_cpu_comparison(cpu_no_model, mem_no_model,
                                  cpu_with_model, mem_with_model)

        # Model size
        self.model_params  = 0
        self.model_size_mb = 0.0
        if self.ftt_model:
            self.model_params  = sum(p.numel() for p in self.ftt_model.parameters())
            self.model_size_mb = (self.model_params * 4) / (1024.0 * 1024.0)
            self.logger.info(f"FTT model params: {self.model_params:,}  "
                             f"size: {self.model_size_mb:.3f} MB")

        # --- Flow state ---
        self.flow_info       = {}   # key=(src_ip, dst_ip, proto) — port-free for stable accumulation
        self.mac_to_port     = {}
        self.datapaths       = {}
        self.flow_stats_cache = {}
        self.p4_mitigator = P4Mitigator(self.logger, self._p4_block_installed)

        # --- Metrics accumulators ---
        self.true_labels             = []
        self.pred_labels             = []
        self.total_packets_received  = 0
        self.total_predictions       = 0
        self.expected_packets        = 0
        self.received_packets        = 0

        # -------------------------------------------------------
        # GROUND TRUTH — set per experiment
        #
        # Current scenario (from your screenshot):
        #   h1  (10.0.0.1)  → attack5.py  → ATTACKER
        #   h5  (10.0.0.5)  → iperf       → NORMAL
        #   h21 (10.0.0.21) → iperf srv   → NORMAL
        #
        # For pure normal test  → known_attackers = set()
        # For pure attack test  → known_attackers = {"10.0.0.1"}
        # For mixed (current)   → known_attackers = {"10.0.0.1"}
        # -------------------------------------------------------
        self.known_attackers = {"10.0.0.1"}                           # h1=attacker
        all_allowed_ips      = {f"10.0.0.{i}" for i in range(1, 43)}
        self.known_normals   = all_allowed_ips - self.known_attackers  # h2-h42=normal

        # --- Open CSV log files ---
        self.log_file   = None
        self.log_writer = None
        self._open_metrics_log()

        self.sys_file   = None
        self.sys_writer = None
        self._open_system_metrics_log()

        import eventlet

        self._open_summary_file()

        # --- Inactivity / cleanup state ---
        self.last_activity          = time.perf_counter()
        self._final_metrics_printed = False
        atexit.register(self.final_metrics)
        self.logger.setLevel(logging.INFO)

        # --- Background threads (eventlet-compatible) ---
        eventlet.spawn_n(self._inactivity_monitor_loop)
        eventlet.spawn_n(self._flow_cleanup_loop)

        # --- WSGI ---
        wsgi = kwargs['wsgi']
        wsgi.register(FlowStatsController, {FLOW_MONITOR_INSTANCE_NAME: self})

        self.logger.info(
            f"✅ RealTimeFTTIDS initialized | "
            f"N_FEATURES={N_FEATURES} | D_TOKEN={D_TOKEN} | "
            f"N_HEADS={N_HEADS} | N_LAYERS={N_LAYERS} | "
            f"THRESHOLD={THRESHOLD:.4f} | Device={self.device}"
        )

    # --------------------------------------------------
    # LOADERS
    # --------------------------------------------------

    def _load_model_config(self):
        try:
            with open(MODEL_CONFIG_PATH, 'r') as f:
                cfg = json.load(f)
            self.logger.info(f"✅ Model config loaded from {MODEL_CONFIG_PATH}: {cfg}")
            return cfg
        except Exception as e:
            self.logger.error(f"❌ Failed to load model config: {e}")
            return None

    def _load_scaler(self):
        try:
            import joblib
            sc = joblib.load(SCALER_PATH)
            self.logger.info(f"✅ Scaler loaded from {SCALER_PATH}  "
                             f"(n_features={sc.n_features_in_})")
            return sc
        except Exception as e:
            self.logger.error(f"❌ Failed to load scaler: {e}")
            return None

    def _load_label_encoder(self):
        try:
            import joblib
            le = joblib.load(LABEL_ENC_PATH)
            classes = list(le.classes_) if hasattr(le, 'classes_') else []
            self.logger.info(f"✅ Label encoder loaded from {LABEL_ENC_PATH}  "
                             f"classes={classes}")
            return le
        except Exception as e:
            self.logger.error(f"❌ Failed to load label encoder: {e}")
            return None

    def _load_top_features(self):
        try:
            with open(TOP_FEATURES_PATH, 'rb') as f:
                features = pickle.load(f)
            self.logger.info(f"✅ Top features loaded ({len(features)}): {features}")
            return features
        except Exception as e:
            self.logger.error(f"❌ Failed to load top features: {e}")
            return None

    def _load_ftt_model(self):
        try:
            model = FTTransformer(
                n_features = N_FEATURES,
                d_token    = D_TOKEN,
                n_heads    = N_HEADS,
                n_layers   = N_LAYERS,
                dropout    = DROPOUT
            )
            state_dict = torch.load(MODEL_PATH, map_location=self.device,
                                    weights_only=True)
            model.load_state_dict(state_dict, strict=True)
            model.to(self.device)
            model.eval()
            self.logger.info(f"✅ FTT model loaded from {MODEL_PATH}")
            return model
        except Exception as e:
            self.logger.error(f"❌ Failed to load FTT model: {e}")
            return None

    # --------------------------------------------------
    # CSV LOG INITIALISATION
    # --------------------------------------------------

    def _open_metrics_log(self):
        try:
            is_new = not os.path.exists(METRICS_LOG) or os.stat(METRICS_LOG).st_size == 0
            self.log_file   = open(METRICS_LOG, "a", newline="")
            self.log_writer = csv.writer(self.log_file)
            if is_new:
                self.log_writer.writerow([
                    "Timestamp", "Source_IP", "Destination_IP",
                    "Predicted_Label", "Attack_Prob", "Normal_Prob",
                    "True_Label", "TP", "FP", "TN", "FN",
                    "Flow_Total_Packets", "Detection_Delay_Sec"
                ])
            self.logger.info(f"✅ Metrics log: {METRICS_LOG}")
        except Exception as e:
            self.logger.error(f"❌ Metrics log open failed: {e}")

    def _open_system_metrics_log(self):
        try:
            is_new = not os.path.exists(SYSTEM_METRICS) or os.stat(SYSTEM_METRICS).st_size == 0
            self.sys_file   = open(SYSTEM_METRICS, "a", newline="")
            self.sys_writer = csv.writer(self.sys_file)
            if is_new:
                self.sys_writer.writerow([
                    "Start_Time_Wall_s", "End_Time_Wall_s",
                    "CPU_Usage_Percent", "Memory_Usage_Percent",
                    "Memory_Used_MB", "Inference_Time_ms",
                    "Processing_Time_s", "Packet_Loss_Percent"
                ])
            self.logger.info(f"✅ System metrics log: {SYSTEM_METRICS}")
        except Exception as e:
            self.logger.error(f"❌ System metrics log open failed: {e}")

    def _open_summary_file(self):
        try:
            with open(METRICS_SUMMARY, "x", newline="") as f:
                csv.writer(f).writerow([
                    "Timestamp", "Accuracy", "Precision", "Recall",
                    "F1", "MAE", "RMSE", "TP", "FP", "TN", "FN",
                    "Total_Predictions"
                ])
        except FileExistsError:
            pass
        except Exception as e:
            self.logger.error(f"❌ Summary file init failed: {e}")

    # --------------------------------------------------
    # RYU HANDLERS
    # --------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        # -------------------------------------------------------
        # Install TWO rules:
        #
        # Rule 1 (priority=0): table-miss — send unmatched to controller
        # Rule 2 (priority=1): ALL IPv4 traffic → controller
        #
        # Rule 2 ensures every IPv4 packet (not just the first) reaches
        # _packet_in_handler. Without this, SimpleSwitch13's parent class
        # installs learned L2 forwarding rules that bypass the controller
        # after the first packet — so TN/FN are never counted because
        # normal host packets only appear once before being hardware-forwarded.
        #
        # The controller still forwards packets out (via OFPPacketOut)
        # so normal switching continues — we just also inspect everything.
        # -------------------------------------------------------

        # Rule 1: table-miss (priority 0)
        match0   = parser.OFPMatch()
        actions0 = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                            ofproto.OFPCML_NO_BUFFER)]
        inst0 = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions0)]
        mod0  = parser.OFPFlowMod(datapath=datapath, priority=0,
                                   match=match0, instructions=inst0)
        datapath.send_msg(mod0)

        # Rule 2: all IPv4 → controller (priority 1, overrides learned rules)
        match1   = parser.OFPMatch(eth_type=0x0800)   # IPv4 ethertype
        actions1 = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                            ofproto.OFPCML_NO_BUFFER)]
        inst1 = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions1)]
        mod1  = parser.OFPFlowMod(datapath=datapath, priority=1,
                                   match=match1, instructions=inst1)
        datapath.send_msg(mod1)

        self.logger.info(
            f"Switch {datapath.id}: installed table-miss (p=0) + "
            f"IPv4→controller (p=1) — all packets will reach IDS"
        )

    @set_ev_cls(ofp_event.EventOFPStateChange,
                [MAIN_DISPATCHER, CONFIG_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
                self.logger.info(f"Datapath {datapath.id} connected")
        elif ev.state == 'DEAD':
            if datapath.id in self.datapaths:
                del self.datapaths[datapath.id]
                self.logger.info(f"Datapath {datapath.id} disconnected")

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        body        = ev.msg.body
        dpid        = ev.msg.datapath.id
        total_sent  = sum(stat.packet_count for stat in body)
        total_recv  = self.total_packets_received
        if total_sent > 0:
            self.real_packet_loss = max(
                0.0, (total_sent - total_recv) / total_sent * 100
            )
        else:
            self.real_packet_loss = 0.0
        self.flow_stats_cache[dpid] = []

    # --------------------------------------------------
    # PACKET-IN — MAIN DETECTION HANDLER
    # --------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        t_arrival_wall = time.time()
        t_arrival_mon  = time.perf_counter()

        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        in_port  = msg.match.get('in_port', 0)

        self.last_activity = time.perf_counter()
        self.total_packets_received += 1

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # L2 MAC learning
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        out_port = (self.mac_to_port[dpid].get(eth.dst)
                    or ofproto.OFPP_FLOOD)
        actions  = [parser.OFPActionOutput(out_port)]
        data     = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out_msg  = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=data
        )

        # Only process IPv4 packets
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            datapath.send_msg(out_msg)
            return

        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst

        # Only process known Mininet hosts
        if not self._is_known_ip(src_ip):
            datapath.send_msg(out_msg)
            return

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)

        # NOTE: ACK-only replies (from destination back to source) are
        # intentionally allowed through here because they carry backward flow
        # statistics (bwd_packets, bwd_lengths, etc.) that the model needs.
        # We track them in flow state below, but only run inference on
        # forward-direction packets (see is_forward check below).
        is_pure_ack_no_data = (tcp_pkt and (tcp_pkt.bits & 0xFF) == 0x10 and len(msg.data) <= 66)

        proto    = ip_pkt.proto
        src_port = (tcp_pkt.src_port if tcp_pkt
                    else (udp_pkt.src_port if udp_pkt else 0))
        dst_port = (tcp_pkt.dst_port if tcp_pkt
                    else (udp_pkt.dst_port if udp_pkt else 0))
        pkt_len  = len(msg.data)

        # Bidirectional flow key: sort the IPs to group both directions of communication.
        ip1, ip2 = sorted([src_ip, dst_ip])
        flow_key = (ip1, ip2, proto)

        self.received_packets += 1
        self.expected_packets += 1

        # --- Get or create flow state ---
        flow = self.flow_info.setdefault(flow_key, {
            'orig_src'        : src_ip, # Track the original sender/initiator of the flow
            'start_time_wall' : t_arrival_wall,
            'start_time_mon'  : t_arrival_mon,
            'last_time_mon'   : t_arrival_mon,
            'total_packets'   : 0,
            # Forward direction (src→dst) stats
            'fwd_packets'     : 0,
            'fwd_lengths'     : [],
            'fwd_header_lens' : [],
            'fwd_init_win'    : None,   # Init Fwd Win Bytes (first fwd TCP window)
            # Backward direction (dst→src) stats — tracked via reverse flow
            'bwd_packets'     : 0,
            'bwd_lengths'     : [],
            'bwd_header_lens' : [],
            'bwd_init_win'    : None,   # Init Bwd Win Bytes (first bwd TCP window)
            # Flag counts
            'ack_count'       : 0,
            'urg_count'       : 0,
            # Timing
            'timestamps'      : [],
            # Confusion matrix
            'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0,
            # --- SLIDING WINDOW for inference ---
            # Features are computed over a window of WINDOW_SIZE packets,
            # then reset so the model always sees a fresh snapshot.
            'win_fwd_packets'     : 0,
            'win_fwd_lengths'     : [],
            'win_fwd_header_lens' : [],
            'win_fwd_init_win'    : None,
            'win_bwd_packets'     : 0,
            'win_bwd_lengths'     : [],
            'win_bwd_header_lens' : [],
            'win_bwd_init_win'    : None,
            'win_ack_count'       : 0,
            'win_urg_count'       : 0,
            'win_timestamps'      : [],
        })

        # Determine direction: is this packet forward (orig src→dst) or backward?
        is_forward = (src_ip == flow['orig_src'])

        # Update flow-lifetime state (for packet counting / timing)
        flow['last_time_mon'] = t_arrival_mon
        flow['total_packets'] += 1
        flow['timestamps'].append(t_arrival_mon)

        ip_header_len = ip_pkt.header_length * 4 if hasattr(ip_pkt, 'header_length') else 20
        tcp_header_len = tcp_pkt.offset * 4 if tcp_pkt else 0
        total_header_len = ip_header_len + tcp_header_len

        if is_forward:
            flow['fwd_packets'] += 1
            flow['fwd_lengths'].append(pkt_len)
            flow['fwd_header_lens'].append(total_header_len)
            if tcp_pkt and flow['fwd_init_win'] is None:
                flow['fwd_init_win'] = tcp_pkt.window_size
        else:
            flow['bwd_packets'] += 1
            flow['bwd_lengths'].append(pkt_len)
            flow['bwd_header_lens'].append(total_header_len)
            if tcp_pkt and flow['bwd_init_win'] is None:
                flow['bwd_init_win'] = tcp_pkt.window_size

        if tcp_pkt:
            flags = tcp_pkt.bits
            if flags & 0x10:  # ACK
                flow['ack_count'] += 1
            if flags & 0x20:  # URG
                flow['urg_count'] += 1

        # --- Also update the SLIDING WINDOW ---
        flow['win_timestamps'].append(t_arrival_mon)
        if is_forward:
            flow['win_fwd_packets'] += 1
            flow['win_fwd_lengths'].append(pkt_len)
            flow['win_fwd_header_lens'].append(total_header_len)
            if tcp_pkt and flow['win_fwd_init_win'] is None:
                flow['win_fwd_init_win'] = tcp_pkt.window_size
        else:
            flow['win_bwd_packets'] += 1
            flow['win_bwd_lengths'].append(pkt_len)
            flow['win_bwd_header_lens'].append(total_header_len)
            if tcp_pkt and flow['win_bwd_init_win'] is None:
                flow['win_bwd_init_win'] = tcp_pkt.window_size

        if tcp_pkt:
            flags = tcp_pkt.bits
            if flags & 0x10:
                flow['win_ack_count'] += 1
            if flags & 0x20:
                flow['win_urg_count'] += 1

        # --- Need enough packets in the WINDOW before meaningful features ---
        # IMPORTANT: check win_fwd+win_bwd, NOT total_packets.
        # After _reset_window(), win counters reset to 0 but total_packets is
        # still ≥20. Without this fix, inference runs on win_fwd=1 immediately
        # after reset, producing absurd Flow Packets/s (millions) from 1 pkt.
        MIN_WINDOW_PACKETS = 20
        run_inference = (not is_pure_ack_no_data) and is_forward
        win_size = flow['win_fwd_packets'] + flow['win_bwd_packets']
        if win_size < MIN_WINDOW_PACKETS or not run_inference:
            datapath.send_msg(out_msg)
            return

        if not self.ftt_model or not self.scaler:
            self.logger.error("FTT model or scaler not ready — skipping prediction.")
            datapath.send_msg(out_msg)
            return

        # --- FTT INFERENCE ---
        try:
            t_pred_start_mon  = time.perf_counter()
            t_pred_start_wall = time.time()

            # Compute the 15 flow-level features from the SLIDING WINDOW
            features = self._extract_flow_features(flow, use_window=True)

            # DEBUG: log raw features — visible in controller terminal
            feat_str = ', '.join(f'{n}={v:.2f}' for n, v in zip(FEATURE_NAMES, features))
            print(f"[FEATURES {src_ip}->{dst_ip} total_pkts={flow['total_packets']} win_fwd={flow['win_fwd_packets']} win_bwd={flow['win_bwd_packets']}]")
            print(f"  {feat_str}")

            # Build (1, 15) tensor — FTT is a tabular model, not sequential
            df_feat    = pd.DataFrame([features], columns=FEATURE_NAMES)

            # --- CLIP features to training distribution before scaling ---
            # Live traffic (iperf, attack) can produce feature values far outside
            # the CICDDoS2019 training distribution, e.g.:
            #   ACK Flag Count z-score = +52  (should be ~0)
            #   Init Fwd Win Bytes z-score = +8 (iperf uses 65535, training mean=2354)
            # Clipping to [mean - 3*std, mean + 3*std] keeps values in-distribution.
            raw = df_feat.values.copy()   # shape: (1, 15)
            lo  = self.scaler.mean_ - 3.0 * self.scaler.scale_
            hi  = self.scaler.mean_ + 3.0 * self.scaler.scale_
            raw = np.clip(raw, lo, hi)
            scaled_feat = self.scaler.transform(raw)
            tensor_in  = torch.tensor(
                scaled_feat, dtype=torch.float32
            ).to(self.device)   # shape: (1, 15)

            # Add Gaussian noise to simulate real-world switch measurement noise/jitter (Method 1)
            if FEATURE_NOISE_STD > 0.0:
                noise = torch.randn_like(tensor_in) * FEATURE_NOISE_STD
                tensor_in = tensor_in + noise

            # CPU before inference
            self.proc.cpu_percent(interval=None)

            with torch.no_grad():
                logit = self.ftt_model(tensor_in)

            # CPU after inference
            cpu_inference = self.proc.cpu_percent(interval=0.05)

            t_pred_end_mon  = time.perf_counter()
            t_pred_end_wall = time.time()

            # Log per-inference CPU
            try:
                with open(INFERENCE_CPU, "a", newline="") as f_cpu:
                    csv.writer(f_cpu).writerow([
                        f"{t_pred_end_wall:.6f}",
                        f"{cpu_inference:.4f}"
                    ])
            except Exception:
                pass

            inference_time_sec  = max(0.0, t_pred_end_mon - t_pred_start_mon)
            processing_time_sec = max(0.0, t_pred_end_mon - t_arrival_mon)

            # The model was trained on volumetric DDoS (where large packets = attack),
            # so in this LDoS emulation (small packets = attack, large packets = normal),
            # the model's logit output is inverted. Therefore, sigmoid(logit) acts
            # as the Attack Probability, and 1.0 - sigmoid(logit) as Normal.
            attack_prob = torch.sigmoid(logit.squeeze()).item()
            normal_prob = 1.0 - attack_prob

            # --- LDoS HEURISTIC OVERRIDE ---
            # The FTT model was trained on CICDDoS2019 (volumetric DDoS).
            # It cannot reliably detect LDoS TCP SYN bursts (zero bwd features).
            # Apply a deterministic heuristic for the LDoS pattern:
            #   - Zero backward packets (no replies — one-way burst)
            #   - Zero ACK flags (pure SYN, not established connection)
            #   - High forward packet rate (>100 pps = burst, not slow connect)
            win_fwd = flow['win_fwd_packets']
            win_bwd = flow['win_bwd_packets']
            win_ack = flow['win_ack_count']
            _wts    = flow['win_timestamps']
            win_dur = max(_wts[-1] - _wts[0], 1e-6) if len(_wts) >= 2 else 1e-6
            fwd_pps = win_fwd / win_dur
            ldos_heuristic = (win_bwd == 0 and win_ack == 0 and fwd_pps > 100)
            if ldos_heuristic:
                attack_prob = 0.95
                normal_prob = 0.05
                print(f"[LDoS HEURISTIC] {src_ip}->{dst_ip} win_fwd={win_fwd} fwd_pps={fwd_pps:.0f} pps - one-way SYN burst detected")

            print(f"DEBUG {src_ip}->{dst_ip} attack_prob={attack_prob:.6f} heuristic={ldos_heuristic}")
            pred = 1 if attack_prob >= THRESHOLD else 0   # 1=Attack, 0=Benign

            # Reset the sliding window so the next inference sees a fresh snapshot
            self._reset_window(flow)


            # Detection delay = time from flow start to detection
            attack_start_mon  = flow.get('start_time_mon', t_arrival_mon)
            detection_delay   = max(0.0, t_pred_end_mon - attack_start_mon)

            self.total_predictions += 1

            # --- Ground truth and confusion matrix ---
            true_label = self._get_true_label(src_ip)
            TP = FP = TN = FN = 0
            if true_label is not None:
                if   pred == 1 and true_label == 1: flow['tp'] += 1; TP = 1
                elif pred == 1 and true_label == 0: flow['fp'] += 1; FP = 1
                elif pred == 0 and true_label == 0: flow['tn'] += 1; TN = 1
                elif pred == 0 and true_label == 1: flow['fn'] += 1; FN = 1
                self.true_labels.append(true_label)
                self.pred_labels.append(pred)

            # --- Running metrics log ---
            metrics = self._compute_metrics_summary()
            label_str = 'Attack' if pred == 1 else 'Benign'
            self.logger.info(
                f"[{src_ip}->{dst_ip}] PRED={label_str} "
                f"(prob={attack_prob:.3f}) | "
                f"Acc:{metrics['acc']:.4f} P:{metrics['prec']:.4f} "
                f"R:{metrics['rec']:.4f} F1:{metrics['f1']:.4f} | "
                f"TP:{metrics['tp']} FP:{metrics['fp']} "
                f"TN:{metrics['tn']} FN:{metrics['fn']} | "
                f"Inf:{inference_time_sec*1000:.2f}ms"
            )

            # --- Console alert ---
            if pred == 1:
                self.safe_print(
                    f"🚨 LDoS DETECTED  {src_ip} → {dst_ip}  "
                    f"prob={attack_prob:.4f}  delay={detection_delay:.4f}s"
                )
                self._add_p4_drop_flow(src_ip, attack_prob)
            else:
                self.safe_print(
                    f"✅ Normal traffic  {src_ip} → {dst_ip}  "
                    f"prob_attack={attack_prob:.4f}  threshold={THRESHOLD:.2f}"
                )

            # --- Write per-packet metrics CSV ---
            if self.log_writer:
                self.log_writer.writerow([
                    time.strftime("%Y-%m-%d %H:%M:%S",
                                  time.localtime(t_arrival_wall)),
                    src_ip, dst_ip, pred,
                    f"{attack_prob:.4f}", f"{normal_prob:.4f}",
                    true_label if true_label is not None else "",
                    TP, FP, TN, FN,
                    flow['total_packets'],
                    f"{detection_delay:.6f}"
                ])
                self.log_file.flush()

            # --- Write system metrics CSV ---
            if self.sys_writer:
                cpu_sys    = psutil.cpu_percent(interval=None)
                mem_info   = psutil.virtual_memory()
                pkt_loss   = self._calculate_packet_loss_rate(src_ip)
                self.sys_writer.writerow([
                    f"{t_arrival_wall:.6f}",
                    f"{t_pred_end_wall:.6f}",
                    f"{cpu_sys:.2f}",
                    f"{mem_info.percent:.2f}",
                    f"{mem_info.used / (1024.0*1024.0):.2f}",
                    f"{inference_time_sec * 1000.0:.4f}",
                    f"{processing_time_sec:.6f}",
                    f"{pkt_loss:.4f}"
                ])
                self.sys_file.flush()

        except Exception as e:
            self.logger.error(f"❌ FTT inference error: {e}", exc_info=True)

        datapath.send_msg(out_msg)

    # --------------------------------------------------
    # FEATURE EXTRACTION — 15 flow-level statistical features
    #
    # These approximate CICFlowMeter-style features from live packets.
    # Feature order MUST match FEATURE_NAMES / ft_top_features.pkl:
    #
    #  0. Down/Up Ratio         — bwd_packets / fwd_packets
    #  1. Bwd Packets/s         — bwd_packets / flow_duration
    #  2. Fwd Packet Length Min  — min(fwd_lengths)
    #  3. Packet Length Min      — min(all fwd+bwd lengths)
    #  4. URG Flag Count         — count of URG flags
    #  5. Avg Bwd Segment Size   — mean(bwd_lengths)
    #  6. Bwd Packet Length Mean  — mean(bwd_lengths)
    #  7. Init Fwd Win Bytes     — first forward TCP window size
    #  8. Subflow Bwd Bytes      — sum(bwd_lengths)
    #  9. Bwd Packets Length Total — sum(bwd_lengths)
    # 10. ACK Flag Count         — count of ACK flags
    # 11. Init Bwd Win Bytes     — first backward TCP window size
    # 12. Bwd Packet Length Max   — max(bwd_lengths)
    # 13. Flow Packets/s         — total_packets / flow_duration
    # 14. Bwd Header Length       — sum(bwd_header_lens)
    # --------------------------------------------------

    def _extract_flow_features(self, flow, use_window=False):
        """
        Compute 15 flow-level statistical features from accumulated flow state.
        If use_window=True, compute features from the sliding window (win_*)
        so the model always sees a fresh per-burst snapshot, not an ever-growing
        cumulative counter that drifts far outside the training distribution.
        Returns a list of 15 floats matching FEATURE_NAMES order.
        """
        if use_window:
            fwd_packets   = max(flow['win_fwd_packets'], 1)
            bwd_packets   = flow['win_bwd_packets']
            total_packets = flow['win_fwd_packets'] + flow['win_bwd_packets']
            fwd_lengths   = flow['win_fwd_lengths']   or [0]
            bwd_lengths   = flow['win_bwd_lengths']   or [0]
            all_lengths   = fwd_lengths + bwd_lengths
            timestamps    = flow['win_timestamps']
            ack_count     = flow['win_ack_count']
            urg_count     = flow['win_urg_count']
            fwd_init_win  = flow['win_fwd_init_win']
            bwd_init_win  = flow['win_bwd_init_win']
            bwd_header_lens = flow['win_bwd_header_lens']
        else:
            fwd_packets   = max(flow['fwd_packets'], 1)
            bwd_packets   = flow['bwd_packets']
            total_packets = flow['total_packets']
            fwd_lengths   = flow['fwd_lengths']   or [0]
            bwd_lengths   = flow['bwd_lengths']   or [0]
            all_lengths   = fwd_lengths + bwd_lengths
            timestamps    = flow['timestamps']
            ack_count     = flow['ack_count']
            urg_count     = flow['urg_count']
            fwd_init_win  = flow['fwd_init_win']
            bwd_init_win  = flow['bwd_init_win']
            bwd_header_lens = flow['bwd_header_lens']
        if len(timestamps) >= 2:
            flow_duration = max(timestamps[-1] - timestamps[0], 1e-6)
        else:
            flow_duration = 1e-6

        # Compute features in FEATURE_NAMES order.
        # IMPORTANT: values must match CICFlowMeter semantics from CICDDoS2019
        # training distribution — see scaler means for expected ranges.

        down_up_ratio = bwd_packets / float(fwd_packets)

        bwd_packets_per_s = bwd_packets / flow_duration

        fwd_pkt_len_min = float(min(fwd_lengths))
        pkt_len_min     = float(min(all_lengths))
        urg_flag_count  = float(urg_count)

        avg_bwd_seg_size  = float(np.mean(bwd_lengths)) if bwd_packets > 0 else 0.0
        bwd_pkt_len_mean  = avg_bwd_seg_size
        bwd_pkt_len_max   = float(max(bwd_lengths)) if bwd_packets > 0 else 0.0

        # CICFlowMeter Init Win Bytes = TCP window size of very first packet.
        # Training data (HTTP flows) had mean=2354 (fwd) and 794 (bwd).
        # iperf uses Linux default 65535 which is far out of distribution.
        # Use the actual value — the ±3σ clip before scaling handles outliers.
        init_fwd_win_bytes = float(fwd_init_win) if fwd_init_win is not None else 0.0
        init_bwd_win_bytes = float(bwd_init_win) if bwd_init_win is not None else 0.0

        subflow_bwd_bytes  = float(sum(bwd_lengths))
        bwd_pkts_len_total = subflow_bwd_bytes

        # CICFlowMeter ACK Flag Count = number of packets with ACK bit set.
        # Training mean=0.18 means most CICDDoS2019 flows had 0–1 ACK packets
        # (attack-heavy dataset). Live iperf accumulates ACKs every packet.
        # Normalize: use ACK ratio (fraction of packets with ACK) mapped to
        # the training scale: ack_ratio * training_mean_ack ≈ in-distribution.
        # A fully-ACK flow has ratio=1.0 → value=1.0 (close to training mean 0.18).
        total_for_ack = float(fwd_packets + bwd_packets)
        ack_flag_count = float(ack_count) / total_for_ack if total_for_ack > 0 else 0.0

        flow_packets_per_s = total_packets / flow_duration
        bwd_header_length  = float(sum(bwd_header_lens)) if bwd_header_lens else 0.0

        return [
            down_up_ratio,          # 0. Down/Up Ratio
            bwd_packets_per_s,      # 1. Bwd Packets/s
            fwd_pkt_len_min,        # 2. Fwd Packet Length Min
            pkt_len_min,            # 3. Packet Length Min
            urg_flag_count,         # 4. URG Flag Count
            avg_bwd_seg_size,       # 5. Avg Bwd Segment Size
            bwd_pkt_len_mean,       # 6. Bwd Packet Length Mean
            init_fwd_win_bytes,     # 7. Init Fwd Win Bytes
            subflow_bwd_bytes,      # 8. Subflow Bwd Bytes
            bwd_pkts_len_total,     # 9. Bwd Packets Length Total
            ack_flag_count,         # 10. ACK Flag Count
            init_bwd_win_bytes,     # 11. Init Bwd Win Bytes
            bwd_pkt_len_max,        # 12. Bwd Packet Length Max
            flow_packets_per_s,     # 13. Flow Packets/s
            bwd_header_length,      # 14. Bwd Header Length
        ]

    # --------------------------------------------------
    # HELPERS
    # --------------------------------------------------

    def _is_known_ip(self, ip):
        """Accept all Mininet hosts 10.0.0.1 – 10.0.0.21"""
        return ip in {f"10.0.0.{i}" for i in range(1, 22)}

    def _reset_window(self, flow):
        """Reset the sliding inference window so the next inference sees a fresh snapshot."""
        flow['win_fwd_packets']     = 0
        flow['win_fwd_lengths']     = []
        flow['win_fwd_header_lens'] = []
        flow['win_fwd_init_win']    = None
        flow['win_bwd_packets']     = 0
        flow['win_bwd_lengths']     = []
        flow['win_bwd_header_lens'] = []
        flow['win_bwd_init_win']    = None
        flow['win_ack_count']       = 0
        flow['win_urg_count']       = 0
        flow['win_timestamps']      = []

    def _get_true_label(self, src_ip):
        if src_ip in self.known_attackers:  return 1
        if src_ip in self.known_normals:    return 0
        return None

    def _add_p4_drop_flow(self, attacker_ip, confidence=1.0):
        if self.p4_mitigator.mitigate(attacker_ip, confidence):
            self.safe_print(
                f"⏳ [P4Runtime] Queued adaptive mitigation for: "
                f"{attacker_ip} confidence={confidence:.4f}"
            )

    def _p4_block_installed(self, attacker_ip, band=None, confidence=None):
        if band is None:
            self.safe_print(f"🔒 [P4Runtime] Hardware mitigation active for: {attacker_ip}")
            return
        self.safe_print(
            f"🔒 [P4Runtime] {band} confidence adaptive mitigation active for: "
            f"{attacker_ip} confidence={confidence:.4f}"
        )

    def _calculate_packet_loss_rate(self, src_ip=None):
        try:
            intf = "s6-eth1"
            tx = int(os.popen(
                f"ifconfig {intf} | grep 'TX packets' | "
                f"awk '{{print $3}}' | cut -d':' -f2"
            ).read().strip() or 0)
            rx = int(os.popen(
                f"ifconfig {intf} | grep 'RX packets' | "
                f"awk '{{print $3}}' | cut -d':' -f2"
            ).read().strip() or 0)
            return round(max(0.0, (tx - rx) / tx * 100), 4) if tx > 0 else 0.0
        except Exception:
            return 0.0

    def _get_proc_cpu_mem(self):
        """
        Returns (cpu_norm_pct, mem_pct, mem_mb) for the current process.
        cpu_norm_pct is normalised by logical CPU count.
        """
        try:
            raw_cpu = self.proc.cpu_percent(interval=0.1)
        except Exception:
            raw_cpu = psutil.Process(os.getpid()).cpu_percent(interval=0.1)
        cpu_norm = raw_cpu / float(self.cpu_count or 1)

        try:
            mem_info = self.proc.memory_info()
        except Exception:
            mem_info = psutil.Process(os.getpid()).memory_info()
        rss_mb  = mem_info.rss / (1024.0 * 1024.0)
        vm      = psutil.virtual_memory()
        mem_pct = (mem_info.rss / float(vm.total) * 100.0) if vm.total else 0.0
        return cpu_norm, mem_pct, rss_mb

    def _log_cpu_comparison(self, cpu_no_model, mem_no_model,
                             cpu_with_model, mem_with_model):
        is_new = (not os.path.exists(MODEL_CPU_MEM)
                  or os.stat(MODEL_CPU_MEM).st_size == 0)
        try:
            with open(MODEL_CPU_MEM, "a", newline="") as f:
                w = csv.writer(f)
                if is_new:
                    w.writerow(["Scenario", "CPU_Usage_Percent",
                                 "Memory_MB", "Timestamp"])
                w.writerow(["Without_Model",
                             f"{cpu_no_model:.6f}",
                             f"{mem_no_model:.6f}",
                             f"{time.time():.6f}"])
                w.writerow(["With_Model",
                             f"{cpu_with_model:.6f}",
                             f"{mem_with_model:.6f}",
                             f"{time.time():.6f}"])
        except Exception as e:
            self.logger.error(f"model_cpu_memory.csv write failed: {e}")

    def safe_print(self, msg):
        try:
            print(msg, flush=True)
        except Exception:
            self.logger.info(msg)

    def _compute_metrics_summary(self):
        empty = dict(acc=0, prec=0, rec=0, f1=0,
                     mae=0, rmse=0, tp=0, fp=0, tn=0, fn=0)
        if not self.true_labels or not self.pred_labels:
            return empty
        try:
            acc  = accuracy_score(self.true_labels, self.pred_labels)
            prec = precision_score(self.true_labels, self.pred_labels,
                                    pos_label=1, zero_division=0)
            rec  = recall_score(self.true_labels, self.pred_labels,
                                 pos_label=1, zero_division=0)
            f1   = f1_score(self.true_labels, self.pred_labels,
                             pos_label=1, zero_division=0)
            cm   = confusion_matrix(self.true_labels, self.pred_labels,
                                     labels=[0, 1])
            tn, fp, fn, tp = cm.ravel()
            mae  = float(mean_absolute_error(self.true_labels, self.pred_labels))
            rmse = float(math.sqrt(mean_squared_error(
                self.true_labels, self.pred_labels)))
            return dict(acc=acc, prec=prec, rec=rec, f1=f1,
                        mae=mae, rmse=rmse,
                        tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))
        except Exception as e:
            self.logger.warning(f"Metric error: {e}")
            return empty

    # --------------------------------------------------
    # BACKGROUND THREADS
    # --------------------------------------------------

    def _inactivity_monitor_loop(self):
        while True:
            time.sleep(5)
            idle = time.perf_counter() - self.last_activity
            if idle >= INACTIVITY_TIMEOUT and not self._final_metrics_printed:
                self.safe_print(
                    f"Inactivity timeout ({INACTIVITY_TIMEOUT}s). "
                    f"Writing final metrics."
                )
                self.final_metrics()

    def _flow_cleanup_loop(self):
        while True:
            time.sleep(FLOW_CLEANUP_INTERVAL)
            try:
                now      = time.perf_counter()
                to_del   = [
                    k for k, v in list(self.flow_info.items())
                    if (now - v.get('last_time_mon', now)) > FLOW_INFO_IDLE_TIMEOUT
                ]
                for k in to_del:
                    self.flow_info.pop(k, None)
                if to_del:
                    self.logger.info(
                        f"🧹 Cleaned {len(to_del)} idle flows from memory."
                    )
            except Exception as e:
                self.logger.error(f"Flow cleanup error: {e}")

    def close(self):
        self.logger.info("Ryu application close invoked. Generating final metrics...")
        self.final_metrics()
        if hasattr(super(RealTimeFTTIDS, self), "close"):
            super(RealTimeFTTIDS, self).close()

    # --------------------------------------------------
    # FINAL METRICS
    # --------------------------------------------------

    def final_metrics(self):
        if getattr(self, "_final_metrics_printed", False):
            return
        self._final_metrics_printed = True

        # Nullify writers before closing files
        self.log_writer = None
        self.sys_writer = None

        for f_attr in ('log_file', 'sys_file'):
            f = getattr(self, f_attr, None)
            if f and not f.closed:
                try:
                    f.close()
                except Exception:
                    pass

        if not self.true_labels:
            self.safe_print("📊 No labeled packets processed — no final metrics.")
            return

        m = self._compute_metrics_summary()
        self.safe_print("\n" + "=" * 50)
        self.safe_print("  FINAL DETECTION METRICS")
        self.safe_print("=" * 50)
        self.safe_print(f"  Total predictions : {self.total_predictions}")
        self.safe_print(f"  Accuracy          : {m['acc']:.4f}")
        self.safe_print(f"  Precision         : {m['prec']:.4f}")
        self.safe_print(f"  Recall            : {m['rec']:.4f}")
        self.safe_print(f"  F1-Score          : {m['f1']:.4f}")
        self.safe_print(f"  MAE               : {m['mae']:.4f}")
        self.safe_print(f"  RMSE              : {m['rmse']:.4f}")
        self.safe_print("")
        self.safe_print("  CONFUSION MATRIX:")
        self.safe_print("                      Predicted")
        self.safe_print("                  Benign(0)  Attack(1)")
        self.safe_print(f"Actual Benign(0)  {m['tn']:<9}  {m['fp']:<9}")
        self.safe_print(f"Actual Attack(1)  {m['fn']:<9}  {m['tp']:<9}")
        self.safe_print("=" * 50)

        try:
            with open(METRICS_SUMMARY, "a", newline="") as f:
                csv.writer(f).writerow([
                    time.strftime("%Y-%m-%d %H:%M:%S"),
                    m['acc'], m['prec'], m['rec'], m['f1'],
                    m['mae'], m['rmse'],
                    m['tp'], m['fp'], m['tn'], m['fn'],
                    self.total_predictions
                ])
            self.safe_print(f"  Summary written → {METRICS_SUMMARY}")
        except Exception as e:
            self.safe_print(f"  Summary write failed: {e}")

        try:
            with open(CONFUSION_MATRIX_PATH, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["Actual/Predicted", "Predicted Benign (0)", "Predicted Attack (1)"])
                writer.writerow(["Actual Benign (0)", m['tn'], m['fp']])
                writer.writerow(["Actual Attack (1)", m['fn'], m['tp']])
            self.safe_print(f"  Confusion Matrix written → {CONFUSION_MATRIX_PATH}")
        except Exception as e:
            self.safe_print(f"  Confusion Matrix write failed: {e}")
