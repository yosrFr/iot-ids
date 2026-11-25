#!/usr/bin/env python3
"""
Per-alert SHAP explanations for the live gateway detector.

For each alert it returns the few features that most pushed the decision toward
the predicted class, so an alert can read:

    attack=scanning  why: src_bytes=44 (+7.62), dst_bytes=46 (+0.84), duration=0.013 (+0.05)

Design note (important for the gateway):
  * For the deployed XGBoost model it uses XGBoost's **native** TreeSHAP
    (`booster.predict(..., pred_contribs=True)`). This runs inside XGBoost's own
    C++ code on the model that is actually loaded, so there is NO dependency on
    the `shap` python package and NO cross-version parsing to break. The gateway
    only needs `xgboost` (which the detector already needs to load the model).
  * For a non-XGBoost model (RandomForest / ExtraTrees / DecisionTree) it falls
    back to the `shap` library's TreeExplainer (those parse cleanly). `shap` is
    imported lazily, so it is only required if you deploy such a model.

Explanations are computed only for flows that are actually flagged (an alert),
so the cost -- a few milliseconds -- is paid a handful of times, not per flow.

Standalone self-test (no Suricata, no dataset needed):
    python3 explain.py                       # explains two synthetic flows
    python3 explain.py --model models/ids_model.joblib
"""

import argparse
import warnings

import numpy as np
import pandas as pd


def _fmt(v):
    """Compact value formatting: ints without decimals, else 3 dp."""
    try:
        if float(v).is_integer():
            return str(int(v))
        return f"{float(v):.3f}"
    except (TypeError, ValueError):
        return str(v)


class AlertExplainer:
    """Signed per-feature contributions for a single prediction."""

    def __init__(self, bundle):
        self.model = bundle["model"]
        self.features = list(bundle["features"])
        le = bundle.get("label_encoder")
        if le is not None:
            self.classes = [str(c) for c in le.classes_]   # XGBoost encoded order
            self._le = le
        else:
            self.classes = [str(c) for c in self.model.classes_]
            self._le = None

        self._booster = None
        self._shap = None
        if hasattr(self.model, "get_booster"):
            # XGBoost -> native TreeSHAP, no `shap` package needed
            import xgboost as xgb
            self._xgb = xgb
            self._booster = self.model.get_booster()
        else:
            # sklearn tree model -> shap library (lazy import)
            import shap
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                self._shap = shap.TreeExplainer(self.model)

    # prediction helper (same label the detector gets)
    def predict_label(self, X_row):
        X = X_row[self.features]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            p = self.model.predict(X)
        if self._le is not None:
            p = self._le.inverse_transform(p)
        return str(np.asarray(p).ravel()[0])

    def _class_index(self, pred_class):
        try:
            return self.classes.index(str(pred_class))
        except ValueError:
            return None

    def _per_class_contribs(self, X):
        """Row-0 contributions as a (n_classes, n_features) array (bias dropped)."""
        nf = len(self.features)
        if self._booster is not None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                dmat = self._xgb.DMatrix(X)                 # aligns by feature name
                c = np.asarray(self._booster.predict(dmat, pred_contribs=True))
            if c.ndim == 3:                                 # (1, n_classes, nf+1)
                return c[0, :, :-1]
            # 2-D: either (1, nf+1) single output, or (1, n_classes*(nf+1)) flat
            width = c.shape[1]
            if width == nf + 1:
                return c[0, :-1][None, :]
            n_cls = width // (nf + 1)
            return c[0].reshape(n_cls, nf + 1)[:, :-1]
        # shap-library fallback
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            sv = self._shap.shap_values(X, check_additivity=False)
        if isinstance(sv, list):
            return np.stack([np.asarray(s)[0] for s in sv])
        sv = np.asarray(sv)
        if sv.ndim == 3:
            return np.moveaxis(sv[0], -1, 0)                # (classes, features)
        return sv[0][None, :]

    # the one call the detector needs
    def top_features(self, X_row, pred_class, k=3):
        """k features with the largest signed push toward pred_class."""
        X = X_row[self.features]
        per_class = self._per_class_contribs(X)
        ci = self._class_index(pred_class)
        if per_class.shape[0] == 1:
            arr = per_class[0]
        elif ci is not None:
            arr = per_class[ci]
        else:
            arr = np.abs(per_class).sum(axis=0)
        arr = np.asarray(arr, dtype=float)
        vals = X.iloc[0]
        order = np.argsort(-np.abs(arr))[:k]
        return [{"feature": self.features[i],
                 "value": float(vals.iloc[i]),
                 "shap": float(arr[i])} for i in order]

    @staticmethod
    def format_short(tops):
        """'src_bytes=44 (+7.62) | dst_bytes=46 (+0.84)' for logs/alerts.

        Uses ' | ' (not commas) so the string is a single safe field in the
        comma-separated alerts.csv.
        """
        return " | ".join(
            f"{t['feature']}={_fmt(t['value'])} "
            f"({'+' if t['shap'] >= 0 else ''}{t['shap']:.2f})"
            for t in tops
        )


# ---------------------------------------------------------------------------
# Standalone self-test
# ---------------------------------------------------------------------------
def _synthetic_row(features, **overrides):
    row = {f: 0.0 for f in features}
    row.update(overrides)
    return pd.DataFrame([row])[features]


def main():
    ap = argparse.ArgumentParser(description="Self-test the alert explainer.")
    ap.add_argument("--model", default="models/ids_model.joblib")
    ap.add_argument("-k", type=int, default=3, help="features to report per alert")
    args = ap.parse_args()

    import joblib
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        bundle = joblib.load(args.model)
    print(f"loaded {bundle.get('model_name', '?')} | features: {len(bundle['features'])}")
    ex = AlertExplainer(bundle)
    backend = "xgboost native pred_contribs" if ex._booster is not None else "shap TreeExplainer"
    print("backend:", backend)
    print("classes:", ex.classes)

    feats = ex.features
    samples = {
        "tiny probe (scan-like)": _synthetic_row(
            feats, src_bytes=44, dst_bytes=46, src_pkts=1, dst_pkts=1,
            duration=0.013, proto_tcp=1, service_unknown=1),
        "small http flow": _synthetic_row(
            feats, src_bytes=130, dst_bytes=146, src_pkts=2, dst_pkts=2,
            duration=0.04, proto_tcp=1, service_http=1),
    }
    for name, X in samples.items():
        pred = ex.predict_label(X)
        why = ex.format_short(ex.top_features(X, pred, k=args.k))
        print(f"\n{name}\n  predicted: {pred}\n  why: {why}")


if __name__ == "__main__":
    main()
