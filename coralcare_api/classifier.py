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

    def predict(self, img: Image.Image):
        p1 = float(self.model(preprocess(img), training=False).numpy()[0][0])  # sigmoid = P(class index 1)
        return decide(p1, self.threshold, self.label0, self.label1)


class TFLiteClassifier(KerasClassifier):
    """Same model converted to TensorFlow Lite (float32, identical results) for servers with little memory.
    Uses the small LiteRT runtime instead of full TensorFlow (about 10x less memory)."""
    def __init__(self, model_path, class_map_path):
        from ai_edge_litert.interpreter import Interpreter
        self.interpreter = Interpreter(model_path=model_path, num_threads=1)
        self.interpreter.allocate_tensors()
        self._in = self.interpreter.get_input_details()[0]["index"]
        self._out = self.interpreter.get_output_details()[0]["index"]
        with open(class_map_path) as f:
            class_indices = json.load(f)
        inv = {v: k for k, v in class_indices.items()}
        self.label0 = _display_label(inv[0])
        self.label1 = _display_label(inv[1])
        self.name = f"MobileNetV2 ({os.path.basename(model_path)}, TensorFlow Lite)"
        self.threshold = 0.5
        import threading
        self._lock = threading.Lock()          # one interpreter is shared by the request threads

    def predict(self, img: Image.Image):
        x = preprocess(img)
        with self._lock:
            self.interpreter.set_tensor(self._in, x)
            self.interpreter.invoke()
            p1 = float(self.interpreter.get_tensor(self._out)[0][0])
        return decide(p1, self.threshold, self.label0, self.label1)


def decide(p1, t, label0, label1):
    """Label and confidence for probability p1 of class 1 and threshold t.
    The confidence is 50% at the threshold and 100% at 0 or 1, so it is comparable for any threshold
    (with t = 0.5 it is the usual max(p, 1 - p))."""
    if p1 >= t:
        return label1, 0.5 + 0.5 * (p1 - t) / (1.0 - t)
    return label0, 0.5 + 0.5 * (t - p1) / t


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


def load_classifier(config):
    if config.get("MODEL_STUB"):
        return StubClassifier()
    if str(config["MODEL_PATH"]).endswith(".tflite"):
        return TFLiteClassifier(config["MODEL_PATH"], config["CLASS_MAP_PATH"])
    return KerasClassifier(config["MODEL_PATH"], config["CLASS_MAP_PATH"])
