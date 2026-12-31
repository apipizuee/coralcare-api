import json
import os
import numpy as np
from PIL import Image, ImageOps

IMG_SIZE = (224, 224)
HEALTHY = "Healthy Coral"
BLEACHED = "Bleached Coral"


def preprocess(img: Image.Image) -> np.ndarray:
    img = ImageOps.exif_transpose(img)          # respect phone camera orientation
    img = img.convert("RGB").resize(IMG_SIZE, Image.NEAREST)
    x = np.asarray(img, dtype=np.float32) / 255.0
    return np.expand_dims(x, axis=0)            # shape (1, 224, 224, 3)


def _display_label(folder_name: str) -> str:
    return BLEACHED if "bleach" in folder_name.lower() else HEALTHY


class KerasClassifier:
    """Loads the MobileNetV2 model exported by ml/train_coralcare.py."""

    def __init__(self, model_path, class_map_path):
        import tensorflow as tf  # heavy import only when the real model is used
        self.model = tf.keras.models.load_model(model_path)
        with open(class_map_path) as f:
            class_indices = json.load(f)        # e.g. {"bleached_corals": 0, "healthy_corals": 1}
        inv = {v: k for k, v in class_indices.items()}
        self.label0 = _display_label(inv[0])
        self.label1 = _display_label(inv[1])
        self.name = f"MobileNetV2 ({os.path.basename(model_path)})"
        # decision threshold chosen on the validation set (model_config.json, written by ml/train_improved.py)
        self.threshold = 0.5
        cfg = os.path.join(os.path.dirname(model_path), "model_config.json")
        if os.path.exists(cfg):
            with open(cfg) as f:
                c = json.load(f)
            if c.get("model") == os.path.basename(model_path):
                self.threshold = float(c.get("threshold", 0.5))
        if self.threshold != 0.5:
            self.name += f", threshold {self.threshold}"
        # warm-up: the first predict() call builds the TensorFlow graph and is slow,
        # so do it once at start-up instead of during the first user's request
        self.model(np.zeros((1, 224, 224, 3), dtype=np.float32), training=False)
        # second output: the 7 x 7 feature map, used for the explanation and the coral check
        self.dual = None
        self.extra = _load_explain(model_path)
        try:
            inp = tf.keras.Input((224, 224, 3))
            layers = self.model.layers
            fmap = layers[0](inp, training=False)
            x = fmap
            for layer in layers[1:]:
                x = layer(x, training=False)
            self.dual = tf.keras.Model(inp, [x, fmap])
            if self.extra is not None:
                self.extra["w"] = layers[-1].get_weights()[0][:, 0].astype(np.float32)
        except Exception:
            self.dual = None

    def predict(self, img: Image.Image):
        """Average of the eight orientations of the photo (see orientations())."""
        x = np.concatenate([preprocess(v) for v in orientations(img)])
        p1 = float(np.mean(self.model(x, training=False).numpy()[:, 0]))  # sigmoid = P(class index 1)
        return decide(p1, self.threshold, self.label0, self.label1)

    def _run(self, img):
        out, fmap = self.dual(preprocess(img), training=False)
        return float(out.numpy()[0][0]), fmap.numpy()[0]

    def analyse(self, img: Image.Image):
        """Label, confidence, explanation of the result and how much the photo looks like a coral."""
        if self.dual is None or self.extra is None:
            label, conf = self.predict(img)
            return {"label": label, "confidence": conf, "coral_score": None, "explanation": None}
        views = orientations(img)
        p1, fmap = self._run(views[0])
        p1 = float(np.mean([p1] + [self._run(v)[0] for v in views[1:]]))
        label, conf = decide(p1, self.threshold, self.label0, self.label1)
        return {"label": label, "confidence": conf,
                "coral_score": coral_score(fmap.mean(axis=(0, 1)), self.extra["ref"]),
                "explanation": explain(label, conf, fmap, self.extra["w"], img, self.label1)}


class TFLiteClassifier(KerasClassifier):
    """Same model converted to TensorFlow Lite (float32, identical results) for servers with little memory.
    Uses the small LiteRT runtime instead of full TensorFlow (about 10x less memory)."""
    def __init__(self, model_path, class_map_path):
        from ai_edge_litert.interpreter import Interpreter
        self.interpreter = Interpreter(model_path=model_path, num_threads=1)
        self.interpreter.allocate_tensors()
        self._in = self.interpreter.get_input_details()[0]["index"]
        outs = self.interpreter.get_output_details()
        self._out = [o["index"] for o in outs if len(o["shape"]) == 2][0]          # probability
        maps = [o["index"] for o in outs if len(o["shape"]) == 4]                  # 7 x 7 feature map
        self._fmap = maps[0] if maps else None
        self.extra = _load_explain(model_path)
        self.dual = self._fmap is not None
        with open(class_map_path) as f:
            class_indices = json.load(f)
        inv = {v: k for k, v in class_indices.items()}
        self.label0 = _display_label(inv[0])
        self.label1 = _display_label(inv[1])
        self.name = f"MobileNetV2 ({os.path.basename(model_path)}, TensorFlow Lite)"
        self.threshold = 0.5
        import threading
        self._lock = threading.Lock()          # one interpreter is shared by the request threads

    def _prob(self, img):
        with self._lock:
            self.interpreter.set_tensor(self._in, preprocess(img))
            self.interpreter.invoke()
            return float(self.interpreter.get_tensor(self._out)[0][0])

    def predict(self, img: Image.Image):
        """Average of the eight orientations of the photo (see orientations())."""
        p1 = float(np.mean([self._prob(v) for v in orientations(img)]))
        return decide(p1, self.threshold, self.label0, self.label1)

    def _run(self, img):
        x = preprocess(img)
        with self._lock:
            self.interpreter.set_tensor(self._in, x)
            self.interpreter.invoke()
            return (float(self.interpreter.get_tensor(self._out)[0][0]),
                    np.array(self.interpreter.get_tensor(self._fmap)[0]))


def decide(p1, t, label0, label1):
    """Label and confidence for probability p1 of class 1 and threshold t.
    The confidence is 50% at the threshold and 100% at 0 or 1, so it is comparable for any threshold
    (with t = 0.5 it is the usual max(p, 1 - p))."""
    if p1 >= t:
        return label1, 0.5 + 0.5 * (p1 - t) / (1.0 - t)
    return label0, 0.5 + 0.5 * (t - p1) / t


# ---------------------------------------------------------------- same result from any angle
_T = Image.Transpose
# the eight orientations of a photo (rotations by 90 degrees, with and without mirroring)
ORIENTATIONS = (None, _T.FLIP_LEFT_RIGHT, _T.FLIP_TOP_BOTTOM, _T.ROTATE_90, _T.ROTATE_180, _T.ROTATE_270,
                _T.TRANSPOSE, _T.TRANSVERSE)


def orientations(img):
    """The photo in all eight orientations. Averaging the model's answers over them (test-time augmentation)
    gives the same result for a photo that is rotated or mirrored, i.e. taken from another angle."""
    img = ImageOps.exif_transpose(img).convert("RGB")
    return [img if t is None else img.transpose(t) for t in ORIENTATIONS]


# ---------------------------------------------------------------- explanation and coral check
CORAL_REJECT = 0.55      # below: the photo does not look like a coral, no result is given
CORAL_UNSURE = 0.62      # below: a result is given with a warning to check the photo
EXPLAIN_FILE = "coralcare_explain.npz"   # dense-layer weights and reference embeddings of training corals


def _load_explain(model_path):
    path = os.path.join(os.path.dirname(model_path), EXPLAIN_FILE)
    if not os.path.exists(path):
        return None
    d = np.load(path)
    return {"w": d["w"].astype(np.float32), "b": float(d["b"][0]), "ref": d["ref"].astype(np.float32)}


def coral_score(embedding, ref):
    """Mean cosine similarity of the photo's features to its 5 nearest training coral photos (0-1)."""
    e = embedding / (np.linalg.norm(embedding) + 1e-9)
    sims = np.sort(ref @ e)[-5:]
    return float(sims.mean())


def confidence_level(conf):
    return "High" if conf >= 0.85 else ("Moderate" if conf >= 0.70 else "Low")


LEVEL_TEXT = {
    "High": "High confidence: the photo strongly matches this class.",
    "Moderate": "Moderate confidence: some features in the photo also look like the other class.",
    "Low": "Low confidence: the photo shows features of both classes, so the result should be checked by an expert.",
}


def explain(label, conf, fmap, w, img, class1_label):
    """Class activation map (feature map x dense weights): which parts of the photo led to the result,
    with a short reason in words."""
    contrib = fmap @ w                                             # 7 x 7, positive = towards class 1
    evidence = contrib if label == class1_label else -contrib
    pos = np.clip(evidence, 0, None)
    heat = pos / pos.max() if pos.max() > 0 else np.zeros_like(pos)
    level = confidence_level(conf)
    if label == BLEACHED:
        reason = ("The AI based this result mainly on the highlighted areas. Their colour and texture match the "
                  "pale or white coral it learned from bleached examples (bleached coral has lost the algae "
                  "that give it colour).")
    else:
        reason = ("The AI based this result mainly on the highlighted areas. Their colour and texture match the "
                  "brown, green or other coloured coral it learned from healthy examples.")
    return {"summary": reason + " " + LEVEL_TEXT[level], "focus": [[round(float(v), 2) for v in row] for row in heat],
            "confidence_level": level}


class StubClassifier:
    """Stand-in used for automated tests and UI development before the model is trained.
    """
    name = "STUB (brightness rule - not the trained model)"

    def predict(self, img: Image.Image):
        x = preprocess(img)
        brightness = float(x.mean())
        if brightness >= 0.55:
            return BLEACHED, min(0.99, 0.5 + (brightness - 0.55) * 1.1 + 0.01)
        return HEALTHY, min(0.99, 0.5 + (0.55 - brightness) * 0.9 + 0.01)

    def analyse(self, img: Image.Image):
        label, conf = self.predict(img)
        x = preprocess(img)[0]
        grey = float(np.abs(x[..., 0] - x[..., 1]).mean() + np.abs(x[..., 1] - x[..., 2]).mean())
        score = 0.30 if grey < 0.01 else 0.80          # stand-in rule: a colourless photo is "not a coral"
        fmap = np.ones((7, 7, 4), dtype=np.float32)
        w = np.array([1, 0, 0, 0], dtype=np.float32) * (1 if label == HEALTHY else -1)
        return {"label": label, "confidence": conf, "coral_score": score,
                "explanation": explain(label, conf, fmap, w, img, HEALTHY)}


def load_classifier(config):
    if config.get("MODEL_STUB"):
        return StubClassifier()
    if str(config["MODEL_PATH"]).endswith(".tflite"):
        return TFLiteClassifier(config["MODEL_PATH"], config["CLASS_MAP_PATH"])
    return KerasClassifier(config["MODEL_PATH"], config["CLASS_MAP_PATH"])
