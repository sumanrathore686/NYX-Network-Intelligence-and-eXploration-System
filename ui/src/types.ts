export type Endpoint = [ip: string, port: number];

export interface FlowFeatures {
  flow_id: number;
  protocol?: string;
  source_ip?: string;
  source_port?: number;
  destination_ip?: string;
  destination_port?: number;
  packet_count?: number;
  total_bytes?: number;
  total_payload_bytes?: number;
  first_packet_timestamp?: string;
  last_packet_timestamp?: string;
  duration_seconds?: number;
  active_packet_observation_duration_seconds?: number;
  inbound_bytes?: number;
  outbound_bytes?: number;
  other_bytes?: number;
  [key: string]: unknown;
}

export interface IntelligenceEvent {
  flow_id: number;
  protocol: string;
  source: Endpoint;
  destination: Endpoint;
  canonical_endpoint_1?: Endpoint;
  canonical_endpoint_2?: Endpoint;
  traffic_direction?: string;
  identified_service?: {
    service?: string;
    confidence?: string;
    detection_method?: string;
    matched_port?: number | null;
  };
  predicted_communication_type?: string;
  confidence?: number;
  confidence_category?: string;
  insufficient_evidence?: boolean;
  classification_status?: string;
  model_available?: boolean;
  probabilities?: Record<string, number>;
  prediction_status?: string;
  supporting_evidence?: string[];
  conflicting_evidence?: string[];
  observation_limitations?: string[];
  supporting_features?: FlowFeatures;
  related_alerts?: Array<Record<string, unknown>>;
}

export interface FinalFlowPrediction extends IntelligenceEvent {
  prediction_status: string;
  prediction_stage?: string;
  source_ip?: string;
  source_port?: number;
  destination_ip?: string;
  destination_port?: number;
  probabilities?: Record<string, number>;
  flow_completion_status?: string;
  completed_at?: string;
}

export interface PredictionOutcome {
  capture_packet_index: number;
  packet_number: number | null;
  flow_id: number | null;
  outcome: "predicted" | "skipped" | "error";
  predicted_communication_type?: string;
  confidence?: number;
  insufficient_evidence?: boolean;
  reason?: string;
  stage?: string;
  error_message?: string;
}

export interface FlowCsvRow {
  flow_id: string;
  protocol: string;
  source_ip: string;
  source_port: string;
  destination_ip: string;
  destination_port: string;
  packet_count: string;
  total_bytes: string;
  first_packet_timestamp: string;
  last_packet_timestamp: string;
  duration_seconds: string;
  active_packet_observation_duration_seconds: string;
  inbound_bytes: string;
  outbound_bytes: string;
  other_bytes: string;
  [key: string]: string;
}

export interface AlertRow {
  type: string;
  severity: string;
  description: string;
  evidence: string;
  timestamp: string;
}

export interface CaptureSummary {
  source_type?: "live" | "offline" | "snapshot";
  capture_session_id?: string;
  capture_start?: string;
  capture_end?: string;
  capture_wall_clock_duration_seconds?: number;
  capture_active_packet_observation_duration_seconds?: number;
  whole_capture_packet_rate_per_second?: number;
  capture_active_observation_packet_rate_per_second?: number;
  total_packets?: number;
  total_bytes?: number;
  active_flows?: number;
  completed_flows?: number;
  protocol_distribution?: Record<string, number>;
  service_distribution?: Record<string, number>;
  prediction_event_distribution?: Record<string, number>;
  final_completed_flow_prediction_distribution?: Record<string, number>;
  packet_accounting?: {
    packets_captured?: number;
    packets_processed?: number;
    packets_with_final_outcome?: number;
    packets_delivered_to_capture_callback?: number;
    packets_enqueued?: number;
    queue_overflow_drops?: number;
    packets_rejected_after_capture_stop?: number;
    packets_dequeued_for_processing?: number;
    packets_remaining_at_shutdown?: number;
    packets_parsed?: number;
    packets_added_to_tracked_flows?: number;
    prediction_attempts?: number;
    successful_predictions?: number;
    prediction_errors?: number;
    skipped_predictions?: Record<string, number>;
    processing_errors?: number;
    capture_queue_capacity?: number;
    capture_queue_enabled?: boolean;
    current_queue_depth?: number;
    max_queue_depth?: number;
    capture_producer_stopped?: boolean;
    driver_drop_count?: number | null;
    driver_drop_statistics_available?: boolean;
    capture_duration_seconds?: number;
    processing_wall_duration_seconds?: number;
    queue_processing_delay_seconds_total?: number;
    average_queue_processing_delay_seconds?: number;
    max_queue_processing_delay_seconds?: number;
    packet_processing_duration_seconds_total?: number;
    average_packet_processing_duration_seconds?: number;
    max_packet_processing_duration_seconds?: number;
    packets_processed_per_second?: number;
  };
  traffic_characteristics?: {
    inbound_bytes?: number;
    outbound_bytes?: number;
    host_local_bytes?: number;
    other_bytes?: number;
    packet_size_distribution?: Record<string, number>;
    inter_packet_gap_distribution?: Record<string, number>;
    packet_rate_timeline?: Array<{
      offset_seconds: number;
      packet_count: number;
      byte_count: number;
    }>;
    packet_rate_timeline_interval_seconds?: number;
    packet_rate_timeline_duration_seconds?: number;
  };
  pcap_export?: {
    available: boolean;
    packet_count?: number;
    file_size_bytes?: number;
    error?: string | null;
  };
}

export interface CaptureExports {
  summary: CaptureSummary;
  flows: FlowCsvRow[];
  finalPredictions: FinalFlowPrediction[];
  outcomes: PredictionOutcome[];
  intelligence: IntelligenceEvent[];
  alerts: AlertRow[];
  captureId?: string;
  sourceType?: "live" | "offline" | "snapshot";
  pcapExport?: {
    available: boolean;
    packet_count?: number;
    file_size_bytes?: number;
    error?: string | null;
  };
}
