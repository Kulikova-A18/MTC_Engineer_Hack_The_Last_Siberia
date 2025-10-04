import ipaddress
import re
import time
import logging
import sys
import os
from collections import defaultdict
from datetime import datetime
import matplotlib.pyplot as plt
import pandas as pd
import hashlib

#
# i have problem (only me), it help me
#
# def setup_hashlib_compatibility():
#     try:
#         hashlib.md5(usedforsecurity=False)
#         return True
#     except TypeError:
#         try:
#             from reportlab.lib.utils import md5Digest
#
#             def safe_md5Digest(data):
#                 if isinstance(data, str):
#                     data = data.encode('utf-8')
#                 return hashlib.md5(data).digest()
#
#             import reportlab.lib.utils
#             reportlab.lib.utils.md5Digest = safe_md5Digest
#             return True
#         except Exception:
#             return False
#
# setup_hashlib_compatibility()

from enum import Enum

class ErrorType(Enum):
    FILE_READ = "FILE_READ_ERROR"
    FILE_WRITE = "FILE_WRITE_ERROR"
    IP_EXTRACTION = "IP_EXTRACTION_ERROR"
    IP_CONVERSION = "IP_CONVERSION_ERROR"
    IP_VALIDATION = "IP_VALIDATION_ERROR"
    SUBNET_CREATION = "SUBNET_CREATION_ERROR"
    SUBNET_MERGE = "SUBNET_MERGE_ERROR"
    SUBNET_VALIDATION = "SUBNET_VALIDATION_ERROR"
    METRICS_CALCULATION = "METRICS_CALCULATION_ERROR"
    PLOTTING_ERROR = "PLOTTING_ERROR"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    RECOVERY_ERROR = "RECOVERY_ERROR"
    AGGREGATION_ERROR = "AGGREGATION_ERROR"

class LogMessage(Enum):
    START_PROCESSING = "Starting processing"
    COMPLETED_PROCESSING = "Completed processing"
    STAGE_COMPLETED = "Stage completed"
    SKIPPED_INVALID = "Skipped invalid data"
    NO_MORE_MERGES = "No more merges possible"
    TRUNCATING_RESULTS = "Truncating results"
    PROCESSED_CHUNK = "Processed chunk"
    MERGE_ITERATION = "Merge iteration"

class SubnetAggregator:
    def __init__(self, log_file='subnet_aggregator.log'):
        self.ip_address_set = set()
        self.performance_metrics_history = []
        self.final_aggregation_metrics = {}
        self.setup_logging_system(log_file)
        self.IP_ADDRESS_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    def setup_logging_system(self, log_file):
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.system_logger = logging.getLogger(__name__)

    def log_error_event(self, error_type, details=""):
        self.system_logger.error(f"{error_type.value}: {details}")

    def log_warning_message(self, message_type, details=""):
        self.system_logger.warning(f"{message_type.value}: {details}")

    def log_information_message(self, message_type, details=""):
        self.system_logger.info(f"{message_type.value}: {details}")

    def create_visualization_directory(self):
        current_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        visualization_directory = f"subnet_visualizations_{current_timestamp}"
        os.makedirs(visualization_directory, exist_ok=True)
        return visualization_directory, current_timestamp

    def capture_metrics_snapshot(self, processing_stage, count_lost_ips, count_extra_ips, current_subnet_count, ip_coverage_percentage):
        metrics_snapshot = {
            'stage': processing_stage,
            'timestamp': datetime.now(),
            'lost_ips': count_lost_ips,
            'extra_ips': count_extra_ips,
            'subnet_count': current_subnet_count,
            'coverage_percent': ip_coverage_percentage,
            'penalty': count_lost_ips + count_extra_ips * 0.05
        }
        self.performance_metrics_history.append(metrics_snapshot)
        return metrics_snapshot

    def validate_ipv4_address_format(self, ip_address_string: str) -> bool:
        ip_address_components = ip_address_string.split('.')
        if len(ip_address_components) != 4:
            return False
        for component in ip_address_components:
            if not component.isdigit():
                return False
            numeric_value = int(component)
            if numeric_value < 0 or numeric_value > 255:
                return False
            if len(component) > 1 and component[0] == '0':
                return False
        return True

    def extract_unique_ips_from_file_stream(self, input_filename):
        self.log_information_message(LogMessage.START_PROCESSING, f"{input_filename}")
        unique_ip_addresses = set()
        processed_line_count = 0
        invalid_ip_count = 0

        try:
            with open(input_filename, 'r', encoding='utf-8', errors='ignore') as file_handle:
                for line_content in file_handle:
                    processed_line_count += 1
                    ip_matches = self.IP_ADDRESS_PATTERN.findall(line_content)
                    for ip_match in ip_matches:
                        if self.validate_ipv4_address_format(ip_match):
                            unique_ip_addresses.add(ip_match)
                        else:
                            invalid_ip_count += 1

                    if processed_line_count % 100000 == 0:
                        self.log_information_message(LogMessage.PROCESSED_CHUNK, f"{processed_line_count} lines... found {len(unique_ip_addresses)} unique IPs")

            self.log_information_message(LogMessage.COMPLETED_PROCESSING,
                         f"{processed_line_count} lines... extracted {len(unique_ip_addresses)} unique IPs. skipped {invalid_ip_count} invalid")
            return list(unique_ip_addresses)
        except Exception as error:
            self.log_error_event(ErrorType.FILE_READ, str(error))
            return []

    def convert_ip_to_integer(self, ip_address):
        try:
            ip_octets = ip_address.split('.')
            return (int(ip_octets[0]) << 24) + (int(ip_octets[1]) << 16) + \
                   (int(ip_octets[2]) << 8) + int(ip_octets[3])
        except:
            return None

    def convert_integer_to_ip(self, ip_integer):
        return f"{(ip_integer >> 24) & 0xFF}.{(ip_integer >> 16) & 0xFF}.{(ip_integer >> 8) & 0xFF}.{ip_integer & 0xFF}"

    def perform_ip_aggregation_simple(self, ip_address_list, maximum_subnets=64000):
        try:
            network_objects = []
            invalid_ip_count = 0

            for ip_address in ip_address_list:
                try:
                    network_objects.append(ipaddress.IPv4Network(f"{ip_address}/32", strict=False))
                except Exception:
                    invalid_ip_count += 1
                    continue

            self.log_information_message(LogMessage.PROCESSED_CHUNK, f"created {len(network_objects)} network objects... skipped {invalid_ip_count} invalid IPs")

            collapsed_networks = list(ipaddress.collapse_addresses(network_objects))
            aggregated_subnets = [str(network) for network in collapsed_networks]

            if len(aggregated_subnets) > maximum_subnets:
                self.log_warning_message(LogMessage.TRUNCATING_RESULTS, f"From {len(aggregated_subnets)} to {maximum_subnets}")
                aggregated_subnets = aggregated_subnets[:maximum_subnets]

            self.log_information_message(LogMessage.COMPLETED_PROCESSING, f"Aggregated to {len(aggregated_subnets)} subnets")
            return aggregated_subnets

        except Exception as error:
            self.log_error_event(ErrorType.AGGREGATION_ERROR, str(error))
            return []

    def compute_aggregation_metrics_fast(self, original_ip_list, aggregated_subnets):
        try:
            original_ip_integers = []
            for ip_address in original_ip_list:
                ip_integer = self.convert_ip_to_integer(ip_address)
                if ip_integer is not None:
                    original_ip_integers.append(ip_integer)
            original_ip_integers.sort()
            total_original_ips = len(original_ip_integers)

            if total_original_ips == 0:
                return 0, 0

            from bisect import bisect_left, bisect_right

            total_covered_ips = 0
            total_addresses_in_subnets = 0

            for subnet in aggregated_subnets:
                try:
                    network_object = ipaddress.IPv4Network(subnet, strict=False)
                    start_address = int(network_object.network_address)
                    end_address = int(network_object.broadcast_address)
                    total_addresses_in_subnets += network_object.num_addresses

                    left_index = bisect_left(original_ip_integers, start_address)
                    right_index = bisect_right(original_ip_integers, end_address)
                    total_covered_ips += (right_index - left_index)
                except:
                    continue

            lost_ips_count = total_original_ips - total_covered_ips
            extra_ips_count = total_addresses_in_subnets - total_covered_ips
            return lost_ips_count, extra_ips_count

        except Exception as error:
            self.log_error_event(ErrorType.METRICS_CALCULATION, str(error))
            return len(original_ip_list), 0

    def validate_and_reconcile_subnets(self, original_ip_addresses, final_subnet_list):
        try:
            self.log_information_message(LogMessage.START_PROCESSING, "Validation and reconciliation")
            lost_ips_count, extra_ips_count = self.compute_aggregation_metrics_fast(original_ip_addresses, final_subnet_list)
            coverage_percentage = (len(original_ip_addresses) - lost_ips_count) / len(original_ip_addresses) * 100 if original_ip_addresses else 0
            self.capture_metrics_snapshot("Validation", lost_ips_count, extra_ips_count, len(final_subnet_list), coverage_percentage)

            recovery_statistics = {"recovered": 0, "max_possible": 0}
            if lost_ips_count > 0:
                current_subnet_count = len(final_subnet_list)
                maximum_additional_subnets = 64000 - current_subnet_count
                recovery_statistics["max_possible"] = maximum_additional_subnets

                if maximum_additional_subnets > 0:
                    covered_ip_set = set()
                    for subnet in final_subnet_list:
                        try:
                            network = ipaddress.IPv4Network(subnet, strict=False)
                            for ip in original_ip_addresses:
                                if ipaddress.IPv4Address(ip) in network:
                                    covered_ip_set.add(ip)
                        except:
                            continue
                    lost_ip_set = set(original_ip_addresses) - covered_ip_set
                    recovered_subnets = [f"{ip}/32" for ip in list(lost_ip_set)[:maximum_additional_subnets]]
                    final_subnet_list = (final_subnet_list + recovered_subnets)[:64000]
                    recovery_statistics["recovered"] = len(recovered_subnets)
                    self.log_information_message(LogMessage.STAGE_COMPLETED, f"Recovered {len(recovered_subnets)} IPs as /32")

            return final_subnet_list, recovery_statistics
        except Exception as error:
            self.log_error_event(ErrorType.VALIDATION_ERROR, str(error))
            return final_subnet_list, {"recovered": 0, "max_possible": 0}

    def generate_performance_visualizations(self, visualization_directory, timestamp_string):
        try:
            if not self.performance_metrics_history:
                self.log_warning_message(LogMessage.SKIPPED_INVALID, "No metrics data for plotting")
                return []

            metrics_dataframe = pd.DataFrame(self.performance_metrics_history)
            generated_plot_paths = []

            plt.style.use('seaborn-v0_8')
            figure, ((axis1, axis2), (axis3, axis4)) = plt.subplots(2, 2, figsize=(15, 12))
            figure.suptitle(f'Subnet Aggregation Metrics - {timestamp_string}', fontsize=16, fontweight='bold')

            axis1.plot(metrics_dataframe['stage'], metrics_dataframe['lost_ips'], marker='o', linewidth=2, markersize=8, color='red')
            axis1.set_title('Lost IPs per Stage', fontweight='bold')
            axis1.set_xlabel('Processing Stage')
            axis1.set_ylabel('Lost IPs Count')
            axis1.grid(True, alpha=0.3)
            axis1.tick_params(axis='x', rotation=45)
            for stage_index, (stage_name, lost_count) in enumerate(zip(metrics_dataframe['stage'], metrics_dataframe['lost_ips'])):
                axis1.annotate(f'{lost_count:,}', (stage_name, lost_count), textcoords="offset points",
                           xytext=(0,10), ha='center', fontsize=9)

            axis2.plot(metrics_dataframe['stage'], metrics_dataframe['extra_ips'], marker='s', linewidth=2, markersize=8, color='orange')
            axis2.set_title('Extra IPs per Stage', fontweight='bold')
            axis2.set_xlabel('Processing Stage')
            axis2.set_ylabel('Extra IPs Count')
            axis2.grid(True, alpha=0.3)
            axis2.tick_params(axis='x', rotation=45)
            for stage_index, (stage_name, extra_count) in enumerate(zip(metrics_dataframe['stage'], metrics_dataframe['extra_ips'])):
                axis2.annotate(f'{extra_count:,}', (stage_name, extra_count), textcoords="offset points",
                           xytext=(0,10), ha='center', fontsize=9)

            axis3.plot(metrics_dataframe['stage'], metrics_dataframe['penalty'], marker='^', linewidth=2, markersize=8, color='purple')
            axis3.set_title('Penalty Score per Stage', fontweight='bold')
            axis3.set_xlabel('Processing Stage')
            axis3.set_ylabel('Penalty Score')
            axis3.grid(True, alpha=0.3)
            axis3.tick_params(axis='x', rotation=45)
            for stage_index, (stage_name, penalty_value) in enumerate(zip(metrics_dataframe['stage'], metrics_dataframe['penalty'])):
                axis3.annotate(f'{penalty_value:.1f}', (stage_name, penalty_value), textcoords="offset points",
                           xytext=(0,10), ha='center', fontsize=9)

            axis4.plot(metrics_dataframe['stage'], metrics_dataframe['coverage_percent'], marker='d', linewidth=2, markersize=8, color='green')
            axis4.set_title('Coverage Percentage per Stage', fontweight='bold')
            axis4.set_xlabel('Processing Stage')
            axis4.set_ylabel('Coverage (%)')
            axis4.grid(True, alpha=0.3)
            axis4.tick_params(axis='x', rotation=45)
            for stage_index, (stage_name, coverage_value) in enumerate(zip(metrics_dataframe['stage'], metrics_dataframe['coverage_percent'])):
                axis4.annotate(f'{coverage_value:.1f}%', (stage_name, coverage_value), textcoords="offset points",
                           xytext=(0,10), ha='center', fontsize=9)

            plt.tight_layout()
            performance_plot_path = os.path.join(visualization_directory, f'performance_metrics_{timestamp_string}.png')
            plt.savefig(performance_plot_path, dpi=300, bbox_inches='tight')
            plt.close()

            generated_plot_paths.append(performance_plot_path)
            self.log_information_message(LogMessage.STAGE_COMPLETED, f"Performance metrics plot saved: {performance_plot_path}")

            return generated_plot_paths

        except Exception as error:
            self.log_error_event(ErrorType.PLOTTING_ERROR, f"Performance plots: {str(error)}")
            return []

    def generate_comparison_visualization(self, visualization_directory, timestamp_string, original_ip_addresses, final_subnet_list):
        try:
            processing_stages = [metric_entry['stage'] for metric_entry in self.performance_metrics_history]
            lost_ip_counts = [metric_entry['lost_ips'] for metric_entry in self.performance_metrics_history]
            extra_ip_counts = [metric_entry['extra_ips'] for metric_entry in self.performance_metrics_history]
            penalty_scores = [metric_entry['penalty'] for metric_entry in self.performance_metrics_history]
            generated_plot_paths = []

            figure, (axis1, axis2) = plt.subplots(1, 2, figsize=(16, 6))
            figure.suptitle(f'Subnet Aggregation Comparison - {timestamp_string}', fontsize=16, fontweight='bold')

            stage_indices = range(len(processing_stages))
            bar_width = 0.35

            lost_bars = axis1.bar([index - bar_width/2 for index in stage_indices], lost_ip_counts, bar_width, label='Lost IPs', color='red', alpha=0.7)
            extra_bars = axis1.bar([index + bar_width/2 for index in stage_indices], extra_ip_counts, bar_width, label='Extra IPs', color='orange', alpha=0.7)

            axis1.set_xlabel('Processing Stage')
            axis1.set_ylabel('IP Count')
            axis1.set_title('Lost vs Extra IPs per Stage', fontweight='bold')
            axis1.set_xticks(stage_indices)
            axis1.set_xticklabels(processing_stages, rotation=45)
            axis1.legend()
            axis1.grid(True, alpha=0.3)

            axis2.plot(processing_stages, penalty_scores, marker='o', linewidth=3, markersize=8, color='purple', label='Penalty Score')
            axis2.fill_between(processing_stages, penalty_scores, alpha=0.3, color='purple')
            axis2.set_xlabel('Processing Stage')
            axis2.set_ylabel('Penalty Score')
            axis2.set_title('Penalty Score Progression', fontweight='bold')
            axis2.tick_params(axis='x', rotation=45)
            axis2.grid(True, alpha=0.3)
            axis2.legend()

            for stage_index, (stage_name, penalty_value) in enumerate(zip(processing_stages, penalty_scores)):
                axis2.annotate(f'{penalty_value:.1f}', (stage_name, penalty_value), textcoords="offset points",
                           xytext=(0,10), ha='center', fontsize=9, fontweight='bold')

            plt.tight_layout()
            comparison_plot_path = os.path.join(visualization_directory, f'comparison_analysis_{timestamp_string}.png')
            plt.savefig(comparison_plot_path, dpi=300, bbox_inches='tight')
            plt.close()

            generated_plot_paths.append(comparison_plot_path)
            self.log_information_message(LogMessage.STAGE_COMPLETED, f"Comparison plot saved: {comparison_plot_path}")

            return generated_plot_paths

        except Exception as error:
            self.log_error_event(ErrorType.PLOTTING_ERROR, f"Comparison plot: {str(error)}")
            return []

    def generate_final_summary_visualization(self, visualization_directory, timestamp_string, original_ip_addresses, final_subnet_list, final_lost_count, final_extra_count, final_penalty_score):
        try:
            generated_plot_paths = []
            figure, ((axis1, axis2), (axis3, axis4)) = plt.subplots(2, 2, figsize=(15, 12))
            figure.suptitle(f'Final Aggregation Summary - {timestamp_string}', fontsize=16, fontweight='bold')

            covered_ip_count = len(original_ip_addresses) - final_lost_count
            pie_chart_labels = ['Covered IPs', 'Lost IPs', 'Extra IPs']
            pie_chart_sizes = [covered_ip_count, final_lost_count, final_extra_count]
            pie_chart_colors = ['#2ecc71', '#e74c3c', '#f39c12']
            pie_chart_explode = (0.1, 0, 0)

            axis1.pie(pie_chart_sizes, explode=pie_chart_explode, labels=pie_chart_labels, colors=pie_chart_colors, autopct='%1.1f%%',
                   shadow=True, startangle=90)
            axis1.set_title('IP Coverage Distribution', fontweight='bold')

            metric_names = ['Original IPs', 'Covered IPs', 'Lost IPs', 'Extra IPs', 'Subnets']
            metric_values = [len(original_ip_addresses), covered_ip_count, final_lost_count, final_extra_count, len(final_subnet_list)]
            metric_colors = ['blue', 'green', 'red', 'orange', 'purple']

            metric_bars = axis2.bar(metric_names, metric_values, color=metric_colors, alpha=0.7)
            axis2.set_title('Key Aggregation Metrics', fontweight='bold')
            axis2.set_ylabel('Count')
            axis2.tick_params(axis='x', rotation=45)
            axis2.grid(True, alpha=0.3)

            for bar, value in zip(metric_bars, metric_values):
                bar_height = bar.get_height()
                axis2.annotate(f'{value:,}', xy=(bar.get_x() + bar.get_width() / 2, bar_height),
                           xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=9)

            penalty_component_names = ['Lost IPs Penalty', 'Extra IPs Penalty']
            penalty_component_values = [final_lost_count * 1.0, final_extra_count * 0.05]
            penalty_component_colors = ['red', 'orange']

            penalty_bars = axis3.bar(penalty_component_names, penalty_component_values, color=penalty_component_colors, alpha=0.7)
            axis3.set_title('Penalty Score Breakdown', fontweight='bold')
            axis3.set_ylabel('Penalty Points')
            axis3.grid(True, alpha=0.3)

            for bar, value in zip(penalty_bars, penalty_component_values):
                bar_height = bar.get_height()
                axis3.annotate(f'{value:.2f}', xy=(bar.get_x() + bar.get_width() / 2, bar_height),
                           xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=9)

            subnet_mask_distribution = defaultdict(int)
            for subnet in final_subnet_list:
                try:
                    mask_value = int(subnet.split('/')[1])
                    subnet_mask_distribution[mask_value] += 1
                except:
                    continue

            if subnet_mask_distribution:
                mask_values = list(subnet_mask_distribution.keys())
                subnet_counts = list(subnet_mask_distribution.values())
                axis4.bar(mask_values, subnet_counts, color='teal', alpha=0.7)
                axis4.set_title('Subnet Distribution by Mask Length', fontweight='bold')
                axis4.set_xlabel('Mask Length')
                axis4.set_ylabel('Number of Subnets')
                axis4.grid(True, alpha=0.3)

                for mask_index, (mask_length, count) in enumerate(zip(mask_values, subnet_counts)):
                    axis4.annotate(f'{count}', (mask_length, count), textcoords="offset points",
                               xytext=(0,5), ha='center', fontsize=8)

            plt.tight_layout()
            summary_plot_path = os.path.join(visualization_directory, f'final_summary_{timestamp_string}.png')
            plt.savefig(summary_plot_path, dpi=300, bbox_inches='tight')
            plt.close()

            generated_plot_paths.append(summary_plot_path)
            self.log_information_message(LogMessage.STAGE_COMPLETED, f"{summary_plot_path}")

            return generated_plot_paths

        except Exception as error:
            self.log_error_event(ErrorType.PLOTTING_ERROR, f"{str(error)}")
            return []

    def create_detailed_text_report(self, report_file_path, timestamp_string, original_ip_addresses, final_subnet_list, recovery_statistics, total_processing_time):
        try:
            with open(report_file_path, 'w', encoding='utf-8') as report_file:
                report_file.write("SUBNET AGGREGATION REPORT FOR IPv4 ADDRESSES\n")
                report_file.write(f"Report generation time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                report_file.write(f"Total processing time: {total_processing_time:.2f} seconds\n\n")

                report_file.write("1. PROCESSING SUMMARY STATISTICS\n")
                report_file.write(f"Unique IPv4 addresses: {len(original_ip_addresses):,}\n")
                report_file.write(f"Final subnet count: {len(final_subnet_list):,}\n")
                report_file.write(f"Subnet limit: 64,000\n")
                report_file.write(f"Limit utilization: {(len(final_subnet_list)/64000*100):.1f}%\n\n")

                final_metrics = self.performance_metrics_history[-1] if self.performance_metrics_history else {}
                report_file.write("2. AGGREGATION QUALITY METRICS\n")
                report_file.write(f"Lost IPs: {final_metrics.get('lost_ips', 0):,} (penalty: +{final_metrics.get('lost_ips', 0):.1f})\n")
                report_file.write(f"Extra IPs: {final_metrics.get('extra_ips', 0):,} (penalty: +{final_metrics.get('extra_ips', 0)*0.05:.2f})\n")
                report_file.write(f"Coverage: {final_metrics.get('coverage_percent', 0):.1f}%\n")
                report_file.write(f"Total penalty: {final_metrics.get('penalty', 0):.2f}\n\n")

                if recovery_statistics.get("recovered", 0) > 0:
                    report_file.write("3. IP RECOVERY STATISTICS\n")
                    report_file.write(f"Recovered IPs: {recovery_statistics['recovered']:,}\n")
                    report_file.write(f"Maximum possible recovery: {recovery_statistics.get('max_possible', 0):,}\n\n")

                report_file.write("4. SUBNET MASK LENGTH DISTRIBUTION\n")
                mask_length_counts = defaultdict(int)
                for subnet in final_subnet_list:
                    try:
                        mask_length = int(subnet.split('/')[1])
                        mask_length_counts[mask_length] += 1
                    except:
                        continue

                for mask_length in sorted(mask_length_counts.keys()):
                    report_file.write(f"/{mask_length}: {mask_length_counts[mask_length]:,} subnets\n")

            self.log_information_message(LogMessage.STAGE_COMPLETED, f"{report_file_path}")
            return report_file_path

        except Exception as error:
            self.log_error_event(ErrorType.PDF_GENERATION, f"{str(error)}")
            return None

    def execute_subnet_generation(self, input_file_path, output_file_path='subnets.txt'):
        try:
            processing_start_time = time.time()

            visualization_directory, process_timestamp = self.create_visualization_directory()

            extracted_ips = self.extract_unique_ips_from_file_stream(input_file_path)
            if not extracted_ips:
                self.log_error_event(ErrorType.PROCESSING_ERROR, "No IPs extracted")
                return []

            self.capture_metrics_snapshot("Initial Extraction", len(extracted_ips), 0, 0, 100.0)

            aggregated_subnets = self.perform_ip_aggregation_simple(extracted_ips, 64000)
            if not aggregated_subnets:
                self.log_error_event(ErrorType.PROCESSING_ERROR, "No subnets generated")
                return []

            aggregation_lost_count, aggregation_extra_count = self.compute_aggregation_metrics_fast(extracted_ips, aggregated_subnets)
            aggregation_coverage = (len(extracted_ips) - aggregation_lost_count) / len(extracted_ips) * 100 if extracted_ips else 0
            self.capture_metrics_snapshot("After Aggregation", aggregation_lost_count, aggregation_extra_count, len(aggregated_subnets), aggregation_coverage)

            final_subnet_list, recovery_statistics = self.validate_and_reconcile_subnets(extracted_ips, aggregated_subnets)
            if len(final_subnet_list) > 64000:
                final_subnet_list = final_subnet_list[:64000]

            final_lost_count, final_extra_count = self.compute_aggregation_metrics_fast(extracted_ips, final_subnet_list)
            final_penalty_score = final_lost_count + final_extra_count * 0.05
            final_coverage_percentage = (len(extracted_ips) - final_lost_count) / len(extracted_ips) * 100 if extracted_ips else 0

            self.capture_metrics_snapshot("Final Result", final_lost_count, final_extra_count, len(final_subnet_list), final_coverage_percentage)

            self.final_aggregation_metrics = {
                'original_ips': len(extracted_ips),
                'final_subnets': len(final_subnet_list),
                'lost_ips': final_lost_count,
                'extra_ips': final_extra_count,
                'coverage': final_coverage_percentage,
                'penalty': final_penalty_score
            }

            try:
                with open(output_file_path, 'w') as output_file:
                    for subnet_entry in final_subnet_list:
                        output_file.write(subnet_entry + '\n')
                self.log_information_message(LogMessage.COMPLETED_PROCESSING, f"Wrote {len(final_subnet_list)} subnets to {output_file_path}")
            except Exception as error:
                self.log_error_event(ErrorType.FILE_WRITE, str(error))
                return []

            processing_end_time = time.time()
            total_processing_duration = processing_end_time - processing_start_time

            self.generate_performance_visualizations(visualization_directory, process_timestamp)
            self.generate_comparison_visualization(visualization_directory, process_timestamp, extracted_ips, final_subnet_list)
            self.generate_final_summary_visualization(visualization_directory, process_timestamp, extracted_ips, final_subnet_list, final_lost_count, final_extra_count, final_penalty_score)

            text_report_path = os.path.join(visualization_directory, f'report_{process_timestamp}.txt')
            self.create_detailed_text_report(text_report_path, process_timestamp, extracted_ips, final_subnet_list, recovery_statistics, total_processing_duration)

            self.log_information_message(LogMessage.STAGE_COMPLETED, f"total time = {total_processing_duration:.2f}s")
            self.log_information_message(LogMessage.STAGE_COMPLETED, f"report = {text_report_path}")

            return final_subnet_list

        except Exception as error:
            self.log_error_event(ErrorType.PROCESSING_ERROR, str(error))
            return []

if __name__ == "__main__":
    try:
        input_filename = "ip_list.txt"
        output_filename = "subnets.txt"

        if len(sys.argv) > 1:
            input_filename = sys.argv[1]
        if len(sys.argv) > 2:
            output_filename = sys.argv[2]

        subnet_aggregator = SubnetAggregator()
        generated_subnets = subnet_aggregator.execute_subnet_generation(input_filename, output_filename)

        if not generated_subnets:
            logging.error(f"Check log for details")

    except Exception as error:
        logging.error(f"{str(error)}")
