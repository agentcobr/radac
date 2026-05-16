from datetime import datetime
from models import RiskLevel

class RiskEngine:
    def __init__(self):
        self.weights = {
            "authn_strength": 0.25,
            "location_risk": 0.20,
            "time_risk": 0.15,
            "device_risk": 0.20,
            "failure_risk": 0.10,
            "threat_level": 0.10,
        }

    def evaluate_risk(self, user, context):
        risks = {
            "authn_strength": self._calc_authn_risk(user.authn_strength),
            "location_risk": self._calc_location_risk(context['location']),
            "time_risk": self._calc_time_risk(context['timestamp']),
            "device_risk": self._calc_device_risk(context['device_trusted']),
            "failure_risk": self._calc_failure_risk(context['recent_failures']),
            "threat_level": self._calc_threat_risk(context['global_threat']),
        }
        score = sum(self.weights[k] * risks[k] for k in risks)
        level = self._score_to_level(score)
        return score, level, risks

    def _calc_authn_risk(self, strength_val):
        return {0:1.0, 1:0.5, 2:0.1}.get(strength_val, 1.0)
    def _calc_location_risk(self, loc):
        return 0.1 if loc in ['office', 'home'] else 0.7
    def _calc_time_risk(self, dt):
        hour = dt.hour
        return 0.1 if 9<=hour<=17 else (0.5 if 18<=hour<=23 else 0.8)
    def _calc_device_risk(self, trusted):
        return 0.0 if trusted else 0.9
    def _calc_failure_risk(self, cnt):
        return min(1.0, cnt/5.0)
    def _calc_threat_risk(self, threat):
        return {'normal':0.1, 'elevated':0.4, 'critical':0.8}.get(threat,0.5)
    def _score_to_level(self, score):
        if score < 0.33:
            return RiskLevel.LOW
        if score < 0.66:
            return RiskLevel.MEDIUM
        return RiskLevel.HIGH
