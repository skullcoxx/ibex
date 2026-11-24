// SPDX-License-Identifier: Apache-2.0
// Free-running 32-bit Galois LFSR used as the random source for ibex_mask.
//
// Polynomial x^32 + x^22 + x^2 + x + 1 (maximal length, period 2^32 - 1).
// It updates every clock cycle, independent of use, and the state is not
// architecturally visible. As in the masking-ISE paper's RBG, the state is
// used directly as the mask word. This is a pseudo-random functional source
// only: it carries no security claim and has no true-random seed injection.
module ibex_mask_lfsr #(
  parameter logic [31:0] Seed = 32'hACE1_2468
) (
  input  logic        clk_i,
  input  logic        rst_ni,
  output logic [31:0] rnd_data_o,
  output logic        rnd_valid_o
);
  localparam logic [31:0] FeedbackMask = 32'h8020_0003;

  logic [31:0] lfsr_q, lfsr_d;

  assign lfsr_d = (lfsr_q >> 1) ^ (lfsr_q[0] ? FeedbackMask : 32'h0);

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) lfsr_q <= Seed;
    else         lfsr_q <= lfsr_d;
  end

  assign rnd_data_o  = lfsr_q;
  assign rnd_valid_o = 1'b1;
endmodule
