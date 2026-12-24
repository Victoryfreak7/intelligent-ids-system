from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from model_training import ModelTrainer
from ids.evaluation import Evaluator


def main() -> None:
    trainer = ModelTrainer()
    flows = trainer.build_baseline_dataset()
    artifacts = trainer.train(flows)
    trainer.save(artifacts)
    report = Evaluator().evaluate()
    print(report)


if __name__ == "__main__":
    main()
