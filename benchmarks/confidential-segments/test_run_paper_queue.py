"""Scheduling and process-handoff tests; no database or performance measurements."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import run_paper_queue as queue
from workloads import Job


class PaperQueueTest(unittest.TestCase):
    def test_shortest_ready_group_runs_first_and_dependency_is_preserved(self):
        jobs = [Job('qt1', 'formal'), Job('slow', 'synthetic'),
                Job('quick', 'synthetic'), Job('qt4', 'formal')]
        seconds = {'qt1': 1, 'slow': 100, 'quick': 2, 'qt4': 10}
        with patch.object(queue, 'duration', side_effect=lambda job, _: (seconds[job.name], 'test')):
            ordered, _ = queue.ordered_jobs(jobs, [])
        self.assertEqual([j.name for j in ordered], ['quick', 'qt4', 'qt1', 'slow'])

    def test_only_completed_history_supplies_elapsed_time(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            job = Job('qt4', 'formal')
            (root / 'qt4').mkdir()
            (root / 'qt4/failure.json').write_text('{"seconds":1}')
            self.assertEqual(queue.duration(job, [root])[1], 'estimate (not a measured result)')
            (root / 'qt4/complete.json').write_text('{"seconds":123}')
            self.assertEqual(queue.duration(job, [root])[0], 123)

    def test_reordering_retains_full_measurement_identity_and_validator(self):
        with tempfile.TemporaryDirectory() as temp:
            args = SimpleNamespace(history=[], output=Path(temp) / 'results', dry_run=False,
                                   takeover_pid=None)
            before = queue.suite.plan()
            original_jobs = queue.suite.jobs
            def validate(received):
                self.assertIs(received, args)
                self.assertEqual(queue.suite.plan(), before)
                self.assertEqual({j.name for j in queue.suite.jobs()}, {j.name for j in original_jobs()})
            with patch.object(queue.suite, 'run', side_effect=validate) as run:
                queue.run(args)
                run.assert_called_once_with(args)
            self.assertIs(queue.suite.jobs, original_jobs)

    def test_handoff_waits_for_completion_before_interrupting_owned_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = root / 'paper_suite.py'
            script.write_text('''from pathlib import Path
import signal,sys,time
root=Path(sys.argv[2])
def stop(signum, frame):
    assert (root/'active/complete.json').exists()
    (root/'interrupted').touch()
    sys.exit(0)
signal.signal(signal.SIGINT,stop)
(root/'ready').touch()
time.sleep(0.3)
(root/'active').mkdir()
(root/'active/complete.json').write_text('{}')
while True:time.sleep(1)
''')
            process = subprocess.Popen([sys.executable, str(script), '--output', str(root)],
                                       start_new_session=True)
            try:
                deadline = time.monotonic() + 5
                while not (root / 'ready').exists():
                    if time.monotonic() >= deadline:
                        self.fail('Worker did not start')
                    time.sleep(0.01)
                self.assertTrue(queue.original_worker(process.pid, root))
                self.assertFalse(queue.original_worker(process.pid, root / 'unrelated'))
                queue.handoff(process.pid, root, 'active')
                self.assertEqual(process.wait(timeout=5), 0)
                self.assertTrue((root / 'interrupted').is_file())
                self.assertFalse(queue.original_worker(process.pid, root))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == '__main__':
    unittest.main()
