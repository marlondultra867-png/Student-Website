import unittest

from server import grade_result, parse_scores


class GradeCalculationTests(unittest.TestCase):
    def test_weighted_components_and_average_scores(self):
        result = grade_result([80, 100], [70, 90], 70, 60)

        self.assertEqual(result["quiz_average"], 90)
        self.assertEqual(result["activity_average"], 80)
        self.assertEqual(result["total"], 73)
        self.assertEqual(result["equivalent"], "5.00")
        self.assertEqual(result["status"], "Failed")

    def test_passing_mark_and_top_equivalent(self):
        passing = grade_result([75], [75], 75, 75)
        rounding_boundary = grade_result([74.995], [74.995], 74.995, 74.995)
        excellent = grade_result([100], [100], 100, 100)

        self.assertEqual(passing["total"], 75)
        self.assertEqual(passing["equivalent"], "3.00")
        self.assertEqual(passing["status"], "Passed")
        self.assertEqual(rounding_boundary["total"], 75)
        self.assertEqual(rounding_boundary["status"], "Passed")
        self.assertEqual(excellent["equivalent"], "1.00")

    def test_score_lists_accept_zero_and_maximum(self):
        self.assertEqual(parse_scores("0, 100", "Quiz scores"), [0, 100])

    def test_score_lists_reject_empty_and_out_of_range_values(self):
        for value in ("", "70,", "-1", "101", "not a score"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_scores(value, "Quiz scores")


if __name__ == "__main__":
    unittest.main()
