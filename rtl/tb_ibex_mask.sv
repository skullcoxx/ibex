`timescale 1ns/1ps

module tb_ibex_mask;
  localparam int XLEN = 32;
  localparam logic [3:0] OP_MASK = 4'b0000;
  localparam logic [3:0] OP_UNMASK = 4'b0001;
  localparam logic [3:0] OP_REMASK = 4'b0010;
  localparam logic [3:0] OP_XOR = 4'b0011;
  localparam logic [3:0] OP_NOT = 4'b0101;
  localparam logic [3:0] OP_AND = 4'b0100;
  localparam logic [3:0] OP_IOR = 4'b0110;
  localparam logic [3:0] OP_BAD = 4'b1111;

  logic clk = 1'b0;
  logic rst_n = 1'b0;
  always #5 clk = ~clk;

  logic start;
  logic [3:0] op;
  logic [31:0] scalar, x0, x1, y0, y1;
  logic rnd_req, rnd_valid;
  logic [31:0] rnd_data;
  logic busy, result_valid, result_ready;
  logic [31:0] result0, result1;
  logic illegal_op;

  ibex_mask #(.XLEN(XLEN)) dut (
    .clk_i(clk), .rst_ni(rst_n),
    .start_i(start), .op_i(op),
    .scalar_i(scalar), .x0_i(x0), .x1_i(x1),
    .y0_i(y0), .y1_i(y1),
    .rnd_req_o(rnd_req), .rnd_valid_i(rnd_valid),
    .rnd_data_i(rnd_data), .busy_o(busy),
    .result_valid_o(result_valid), .result_ready_i(result_ready),
    .result0_o(result0), .result1_o(result1),
    .illegal_op_o(illegal_op)
  );

  task automatic run_op(
    input logic [3:0] which,
    input logic [31:0] s,
    input logic [31:0] ax0, ax1, by0, by1,
    input logic [31:0] random_word,
    input logic [31:0] expected0, expected1
  );
    begin
      @(negedge clk);
      op = which;
      scalar = s;
      x0 = ax0; x1 = ax1; y0 = by0; y1 = by1;
      rnd_data = random_word;
      start = 1'b1;
      @(negedge clk);
      start = 1'b0;

      if (!(which inside {OP_UNMASK, OP_AND, OP_IOR})) begin
        wait (rnd_req === 1'b1);
        @(negedge clk);
        rnd_valid = 1'b1;
        @(negedge clk);
        rnd_valid = 1'b0;
      end

      wait (result_valid === 1'b1);
      #1;
      if (result0 !== expected0 || result1 !== expected1) begin
        $error("op %0d failed: got {%08x,%08x}, expected {%08x,%08x}",
               which, result0, result1, expected0, expected1);
        $fatal(1);
      end
      if (illegal_op) begin
        $error("unexpected illegal_op for op %0d", which);
        $fatal(1);
      end

      @(negedge clk);
      result_ready = 1'b1;
      @(negedge clk);
      result_ready = 1'b0;
    end
  endtask

  logic [31:0] a, b, c, d, r;

  initial begin
    start = 0; op = 0;
    scalar = 0; x0 = 0; x1 = 0; y0 = 0; y1 = 0;
    rnd_valid = 0; rnd_data = 0; result_ready = 0;

    repeat (3) @(negedge clk);
    rst_n = 1'b1;

    a = 32'h12345678;
    r = 32'hA5A5F00F;
    run_op(OP_MASK, a, 0, 0, 0, 0, r, a ^ r, r);

    a = 32'hDEADBEEF;
    b = 32'h01020304;
    run_op(OP_UNMASK, 0, a, b, 0, 0, 0, a ^ b, 0);

    a = 32'h11223344;
    b = 32'h55667788;
    r = 32'hCAFEBABE;
    run_op(OP_REMASK, 0, a, b, 0, 0, r, a ^ r, b ^ r);

    a = 32'h11112222;
    b = 32'h33334444;
    c = 32'h55556666;
    d = 32'h77778888;
    r = 32'h0F0FF0F0;
    run_op(OP_XOR, 0, a, b, c, d, r, a ^ c ^ r, b ^ d ^ r);

    a = 32'hF0F00F0F;
    b = 32'h12345678;
    r = 32'h13579BDF;
    run_op(OP_NOT, 0, 0, a, 0, 0, r, r, (~a) ^ r);
    if ((result0 ^ result1) !== ~a) begin
      $fatal(1, "NOT recombination failed");
    end

    // AND / IOR (paper Algorithms 7 and 8); no fresh randomness is used.
    a = 32'hF0F00F0F; b = 32'h12345678; c = 32'h0FF0FF00; d = 32'h87654321;
    run_op(OP_AND, 0, a, b, c, d, 0,
           ((a & d) ^ (a | ~c)), ((b & d) ^ (b | ~c)));
    if ((result0 ^ result1) !== ((a ^ b) & (c ^ d))) $fatal(1, "AND recombination failed");
    run_op(OP_IOR, 0, a, b, c, d, 0,
           ((a | d) ^ (a & c)), ((b & d) ^ (b | c)));
    if ((result0 ^ result1) !== ((a ^ b) | (c ^ d))) $fatal(1, "IOR recombination failed");

    // An undefined opcode must be rejected.
    @(negedge clk);
    op = OP_BAD; start = 1'b1;
    @(negedge clk); start = 1'b0;
    wait (result_valid === 1'b1);
    #1;
    if (!illegal_op) $fatal(1, "undefined op should be rejected");
    @(negedge clk); result_ready = 1'b1;
    @(negedge clk); result_ready = 1'b0;

    $display("PASS: mask/unmask/remask/xor/not/and/ior; undefined op rejected");
    $finish;
  end

  initial begin
    #100000;
    $fatal(1, "TIMEOUT");
  end
endmodule
